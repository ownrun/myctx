use anyhow::{Context, Result};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use http::{StatusCode, header};
use myctx_access::sharing::share_new;
use myctx_caller::ErrorCode;
use myctx_schema_tests::begin_role_tx;
use myctx_test_support::fixtures::{
    TestServer, build_multipart_body, count_disk_blobs, header_str, json_arr, json_str, json_uuid,
    shown,
};
use myctx_test_support::mocks::TINY_PNG;
use myctx_types::{CircleAccess, CircleName, RecordUuid, UserId, Username};
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

/// SQL-Managed Circles, Joint Ownership & Fine-Grained Document ACLs
pub async fn circles_and_acls(
    env: &TestServer,
    alice_jwt: &str,
    bob_jwt: &str,
    kid_jwt: &str,
    priv_document_id: &str,
) -> Result<()> {
    // 10.1 orient returns SQL-managed `circles` with `my_role` & `members`
    let alice_orient_c = env.tool_ok(alice_jwt, "orient", json!({})).await?;
    let fam_circle = json_arr(&alice_orient_c, "circles")?
        .iter()
        .find(|c| c["name"] == "family")
        .context("family circle must appear in orient.circles")?;
    assert_eq!(fam_circle["my_role"], "owner");
    assert_eq!(fam_circle["auto_co_own"], false);
    assert_eq!(fam_circle["member_count"], 3);
    let fam_members = json_arr(fam_circle, "members")?;
    assert_eq!(fam_members.len(), 3);
    assert!(
        fam_members
            .iter()
            .any(|m| m["member"] == env.alice_role && m["role"] == "owner")
    );
    assert!(
        fam_members
            .iter()
            .any(|m| m["member"] == env.bob_role && m["role"] == "owner")
    );
    assert!(
        fam_members
            .iter()
            .any(|m| m["member"] == env.kid_role && m["role"] == "write")
    );
    let alice_spaces: Vec<&str> = json_arr(&alice_orient_c, "allowed_spaces")?
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(alice_spaces.contains(&env.alice_role.as_str()));
    assert!(alice_spaces.contains(&"family"));

    let kid_orient_c = env.tool_ok(kid_jwt, "orient", json!({})).await?;
    let kid_fam_circle = json_arr(&kid_orient_c, "circles")?
        .iter()
        .find(|c| c["name"] == "family")
        .context("kid must see family circle")?;
    assert_eq!(kid_fam_circle["my_role"], "write");

    // 10.2 manage_circle lifecycle + Iron Ownership Rules
    let parents_created = env
        .tool_ok(
            alice_jwt,
            "manage_circle",
            json!({
                "action": "create",
                "circle": "parents",
                "description": "Parents private circle",
                "auto_co_own": true,
                "reason": "create parents circle"
            }),
        )
        .await?;
    assert_eq!(parents_created["circle"], "parents");
    assert_eq!(parents_created["action"], "create");
    assert_eq!(parents_created["auto_co_own"], true);
    assert_eq!(parents_created["my_role"], "owner");
    assert_eq!(json_arr(&parents_created, "members")?.len(), 1);

    env.tool_err(
        alice_jwt,
        "manage_circle",
        json!({ "action": "leave", "circle": "parents", "reason": "sole owner cannot leave" }),
        "LAST_OWNER_PROTECTED",
    )
    .await?;

    let parents_updated = env
        .tool_ok(
            alice_jwt,
            "manage_circle",
            json!({
                "action": "update",
                "circle": "parents",
                "description": "Parents joint documents",
                "reason": "clarify description"
            }),
        )
        .await?;
    assert_eq!(parents_updated["description"], "Parents joint documents");

    let refused = env
        .tool_err(
            alice_jwt,
            "manage_circle",
            json!({
                "action": "add_member",
                "circle": "parents",
                "member": env.bob_role,
                "role": "owner",
                "reason": "add bob as co-owner"
            }),
            "PERSON_REQUIRED",
        )
        .await?;
    env.alice_web().await?.answer_change(&refused, true).await?;

    let inv_kid = env
        .tool_ok(
            alice_jwt,
            "manage_circle",
            json!({
                "action": "add_member",
                "circle": "parents",
                "member": env.kid_role,
                "role": "read",
                "reason": "temp read member"
            }),
        )
        .await?;
    assert_eq!(json_arr(&inv_kid, "members")?.len(), 3);

    // Co-owner protection
    env.tool_err(
        alice_jwt,
        "manage_circle",
        json!({
            "action": "set_member_role",
            "circle": "parents",
            "member": env.bob_role,
            "role": "write",
            "reason": "attempt co-owner demote"
        }),
        "CANNOT_MODIFY_CO_OWNER",
    )
    .await?;
    env.tool_err(
        alice_jwt,
        "manage_circle",
        json!({
            "action": "remove_member",
            "circle": "parents",
            "member": env.bob_role,
            "reason": "attempt co-owner remove"
        }),
        "CANNOT_MODIFY_CO_OWNER",
    )
    .await?;
    // Her usual token has no rights for files, which is refused before the role counts.
    let kid_with_files = env.mint_jwt_with_scopes(
        "rauthy-sub-kid",
        "context:read context:write vault:read vault:write sharing:write",
    )?;
    env.tool_err(
        &kid_with_files,
        "manage_circle",
        json!({
            "action": "set_member_role",
            "circle": "parents",
            "member": env.kid_role,
            "role": "owner",
            "reason": "self-promotion attempt"
        }),
        "OWNER_ACCESS_REQUIRED",
    )
    .await?;

    let kid_promoted = env
        .tool_ok(
            alice_jwt,
            "manage_circle",
            json!({
                "action": "set_member_role",
                "circle": "parents",
                "member": env.kid_role,
                "role": "write",
                "reason": "promote kid"
            }),
        )
        .await?;
    assert!(
        json_arr(&kid_promoted, "members")?
            .iter()
            .any(|m| m["member"] == env.kid_role && m["role"] == "write")
    );

    // Somebody loses access, so the person allows it.
    let refused = env
        .tool_err(
            alice_jwt,
            "manage_circle",
            json!({
                "action": "remove_member",
                "circle": "parents",
                "member": env.kid_role,
                "reason": "remove kid from parents"
            }),
            "PERSON_REQUIRED",
        )
        .await?;
    let change = env.alice_web().await?.answer_change(&refused, true).await?;
    assert_eq!(change["records"], json!([]), "{change}");
    let members: i64 =
        sqlx::query_scalar("SELECT count(*) FROM context.circle_members WHERE circle = 'parents'")
            .fetch_one(&env.ephemeral_admin_pool)
            .await?;
    assert_eq!(members, 2);

    // auto_co_own = true: bob keeps owner access even when `parents` is archived
    let auto_co_document = env
        .tool_ok(
            alice_jwt,
            "save_record",
            json!({
                "space": "parents",
                "title": "House Deed",
                "body": "Jointly owned house deed.",
                "tags": ["housing"],
                "reason": "create joint parents doc"
            }),
        )
        .await?;
    let auto_co_document_id = json_str(&auto_co_document, "id")?.to_string();

    let auto_co_get = env
        .tool_ok(bob_jwt, "get_record", json!({ "id": auto_co_document_id }))
        .await?;
    assert_eq!(auto_co_get["my_access"], "owner");
    assert!(
        json_arr(&auto_co_get, "members")?
            .iter()
            .any(|m| m["member"] == env.bob_role && m["role"] == "owner")
    );

    // Managing a circle needs only the documented scopes, which include those for what it shares.
    let archive =
        json!({ "action": "archive", "circle": "parents", "reason": "archive parents circle" });
    for missing in ["context:write", "vault:write"] {
        let scopes = "context:read context:write vault:read vault:write sharing:write";
        let jwt = env.mint_jwt_with_scopes("rauthy-sub-alice", &scopes.replace(missing, ""))?;
        env.tool_err(&jwt, "manage_circle", archive.clone(), "INSUFFICIENT_SCOPE")
            .await?;
    }
    let sharing_jwt = &env.mint_jwt_with_scopes(
        "rauthy-sub-alice",
        "context:read context:write vault:read vault:write sharing:write",
    )?;
    let parents_arch = env.tool_ok(sharing_jwt, "manage_circle", archive).await?;
    assert!(parents_arch["archived_at"].is_string());

    env.tool_err(
        alice_jwt,
        "manage_circle",
        json!({
            "action": "add_member",
            "circle": "parents",
            "member": env.kid_role,
            "role": "read",
            "reason": "invite to archived circle must fail"
        }),
        "INVALID_INPUT",
    )
    .await?;

    let bob_still_owner = env
        .tool_ok(bob_jwt, "get_record", json!({ "id": auto_co_document_id }))
        .await?;
    assert_eq!(bob_still_owner["my_access"], "owner");

    let parents_restored = env
        .tool_ok(
            sharing_jwt,
            "manage_circle",
            json!({ "action": "restore", "circle": "parents", "reason": "restore parents circle" }),
        )
        .await?;
    assert!(parents_restored["archived_at"].is_null());

    // Voluntary circle `leave` succeeds when another owner remains
    env.tool_ok(
        alice_jwt,
        "manage_circle",
        json!({
            "action": "create",
            "circle": "trip2027",
            "description": "Trip planning",
            "reason": "create temp circle"
        }),
    )
    .await?;
    let refused = env
        .tool_err(
            sharing_jwt,
            "manage_circle",
            json!({
                "action": "add_member",
                "circle": "trip2027",
                "member": env.bob_role,
                "role": "owner",
                "reason": "co-owner for trip"
            }),
            "PERSON_REQUIRED",
        )
        .await?;
    env.alice_web().await?.answer_change(&refused, true).await?;
    let leave =
        json!({ "action": "leave", "circle": "trip2027", "reason": "bob leaves trip circle" });
    let refused = env
        .tool_err(bob_jwt, "manage_circle", leave.clone(), "PERSON_REQUIRED")
        .await?;
    env.bob_web().await?.answer_change(&refused, true).await?;
    env.tool_err(bob_jwt, "manage_circle", leave, "NOT_FOUND")
        .await?;

    // 10.3 save_record with create-only `co_owners` + `circles`
    let co_created = env
        .tool_ok(
            alice_jwt,
            "save_record",
            json!({
                "title": "Shared Itinerary",
                "body": "Itinerary created with co_owners and read-capped circle.",
                "tags": ["travel"],
                "co_owners": [env.bob_role],
                "circles": [{ "circle": "family", "access": "read" }],
                "reason": "create with co_owners and circles"
            }),
        )
        .await?;
    assert_eq!(co_created["space"], env.alice_role);
    let co_document_id = json_str(&co_created, "id")?.to_string();

    let co_document_got = env
        .tool_ok(alice_jwt, "get_record", json!({ "id": co_document_id }))
        .await?;
    assert_eq!(co_document_got["my_access"], "owner");
    assert_eq!(json_arr(&co_document_got, "members")?.len(), 2);
    assert_eq!(json_arr(&co_document_got, "circles")?.len(), 1);
    assert_eq!(co_document_got["circles"][0]["circle"], "family");
    assert_eq!(co_document_got["circles"][0]["access"], "read");

    // One refused share takes back the document and the shares before it.
    env.tool_ok(
        bob_jwt,
        "manage_circle",
        json!({ "action": "create", "circle": "bobs_club", "reason": "a circle without alice" }),
    )
    .await?;
    for (co_owners, circle, code) in [
        (
            vec![env.bob_role.as_str(), "missinguser"],
            "parents",
            "INVALID_INPUT",
        ),
        (
            vec![env.bob_role.as_str()],
            "bobs_club",
            "SPACE_ACCESS_DENIED",
        ),
    ] {
        env.tool_err(
            alice_jwt,
            "save_record",
            json!({
                "title": "Refused itinerary",
                "co_owners": co_owners,
                "circles": [{ "circle": "family" }, { "circle": circle }],
                "reason": "one share is refused"
            }),
            code,
        )
        .await?;
        let saved: i64 =
            sqlx::query_scalar("SELECT count(*) FROM context.records WHERE title = $1")
                .bind("Refused itinerary")
                .fetch_one(&env.ephemeral_admin_pool)
                .await?;
        assert_eq!(saved, 0, "{code}");
    }

    // The tool refuses this earlier. The function also does, because nobody confirmed it.
    let sensitive = env
        .tool_ok(
            alice_jwt,
            "save_record",
            json!({ "title": "Safe code", "body": "PIN 4826", "sensitive": true, "reason": "test" }),
        )
        .await?;
    let sensitive = RecordUuid::from_non_nil(json_uuid(&sensitive, "id")?)?;
    let bob = Username::try_new(env.bob_role.as_str())?;
    let family = (CircleName::try_new("family")?, CircleAccess::Read);
    for (co_owners, circles) in [(vec![bob], vec![]), (vec![], vec![family])] {
        let mut tx = env.begin_user_tx(env.alice_id).await?;
        let refused = share_new(&mut tx, sensitive, &co_owners, &circles).await;
        assert_eq!(
            refused.err().map(|err| err.code()),
            Some(ErrorCode::SensitiveShareConfirmationRequired)
        );
        let (members, circles): (i64, i64) = sqlx::query_as(
            "SELECT (SELECT count(*) FROM context.record_members WHERE record_id = $1),
                    (SELECT count(*) FROM context.record_circles WHERE record_id = $1)",
        )
        .bind(sensitive.as_uuid())
        .fetch_one(&mut *tx)
        .await?;
        assert_eq!((members, circles), (1, 0));
    }

    env.tool_err(
        alice_jwt,
        "save_record",
        json!({
            "id": co_document_id,
            "expected_revision": 1,
            "body": "updated",
            "co_owners": [env.kid_role],
            "reason": "must reject co_owners on update"
        }),
        "INVALID_INPUT",
    )
    .await?;
    env.tool_err(
        alice_jwt,
        "save_record",
        json!({
            "id": co_document_id,
            "expected_revision": 1,
            "body": "updated",
            "circles": [{ "circle": "parents", "access": "read" }],
            "reason": "must reject circles on update"
        }),
        "INVALID_INPUT",
    )
    .await?;

    // Joint document ownership rules
    env.tool_err(
        alice_jwt,
        "manage_record_access",
        json!({
            "id": co_document_id,
            "action": "remove_member",
            "member": env.bob_role,
            "reason": "attempt remove co-owner"
        }),
        "CANNOT_MODIFY_CO_OWNER",
    )
    .await?;
    // The circle still lets Bob read it, and the page says so.
    let refused = env
        .tool_err(
            bob_jwt,
            "manage_record_access",
            json!({ "id": co_document_id, "action": "leave", "reason": "bob leaves co-owned document" }),
            "PERSON_REQUIRED",
        )
        .await?;
    let change = env.bob_web().await?.answer_change(&refused, true).await?;
    assert_eq!(change["effects"], json!(["You can only read it."]));
    let left = env
        .tool_ok(bob_jwt, "get_record", json!({ "id": co_document_id }))
        .await?;
    assert_eq!(left["my_access"], "read");

    env.tool_err(
        alice_jwt,
        "manage_record_access",
        json!({ "id": co_document_id, "action": "leave", "reason": "last owner cannot leave" }),
        "LAST_OWNER_PROTECTED",
    )
    .await?;

    // 10.4 Fine-grained ACLs: files on their own, history hiding, read-only enforcement, post-mint demotion, circle read cap
    let acl_v1 = env
        .tool_ok(
            alice_jwt,
            "save_record",
            json!({
                "title": "ACL Protected Doc",
                "body": "Version 1 private draft that must stay hidden from later shares.",
                "tags": ["acl"],
                "reason": "acl v1 draft"
            }),
        )
        .await?;
    let acl_document_id = json_str(&acl_v1, "id")?.to_string();

    let acl_v2 = env
        .tool_ok(
            alice_jwt,
            "save_record",
            json!({
                "id": acl_document_id,
                "expected_revision": 1,
                "body": "Version 2 sanitized text ready to share.",
                "reason": "acl v2 share-ready"
            }),
        )
        .await?;
    assert_eq!(acl_v2["version"], 2);

    let reader = env.bob_web().await?;

    let boundary = "----lc-e2e-boundary";
    let acl_ul = env
        .tool_ok(
            alice_jwt,
            "create_upload_link",
            json!({ "document_id": acl_document_id, "reason": "attach acl scan" }),
        )
        .await?;
    let acl_pdf_bytes = b"%PDF-1.4\n%acl-readonly-download-verify\n%%EOF\n";
    let acl_mp = build_multipart_body(
        boundary,
        &[("description", "ACL scan")],
        Some(("file", "acl-scan.pdf", "application/pdf", acl_pdf_bytes)),
    );
    assert_eq!(
        env.post_multipart(json_str(&acl_ul, "upload_url")?, boundary, acl_mp)
            .await?
            .status(),
        StatusCode::OK
    );

    let acl_document_after_ul = env
        .tool_ok(alice_jwt, "get_record", json!({ "id": acl_document_id }))
        .await?;
    let acl_file_id = json_str(&acl_document_after_ul["files"][0], "id")?.to_string();
    let acl_file_uuid = Uuid::parse_str(&acl_file_id)?;

    let shared = env
        .tool_ok(
            alice_jwt,
            "manage_record_access",
            json!({
                "id": acl_document_id,
                "action": "add_member",
                "member": env.bob_role,
                "role": "read",
                "reason": "grant bob direct read"
            }),
        )
        .await?;
    assert_eq!(shared["sensitive"], false);
    // The answer offers the attached file. Nobody sees it with the document alone.
    assert_eq!(
        shared["files_not_shared"],
        json!({ "count": 1, "files": [{ "id": acl_file_id, "filename": "acl-scan.pdf", "revision": 1 }] })
    );

    let bob_read_document = env
        .tool_ok(bob_jwt, "get_record", json!({ "id": acl_document_id }))
        .await?;
    assert_eq!(bob_read_document["my_access"], "read");
    assert_eq!(bob_read_document["version"], 2);
    env.tool_err(
        bob_jwt,
        "get_record",
        json!({ "id": acl_document_id, "version": 1 }),
        "NOT_FOUND",
    )
    .await?;

    assert_eq!(json_arr(&bob_read_document, "files")?.len(), 0);
    env.tool_err(
        bob_jwt,
        "get_file",
        json!({ "id": acl_file_id }),
        "NOT_FOUND",
    )
    .await?;
    let file_shared = env
        .tool_ok(
            alice_jwt,
            "manage_record_access",
            json!({
                "id": acl_file_id,
                "action": "add_member",
                "member": env.bob_role,
                "role": "read",
                "reason": "share the scan too"
            }),
        )
        .await?;
    assert!(
        file_shared.get("files_not_shared").is_none(),
        "{file_shared}"
    );
    let bob_dl_resp = env.download_raw(bob_jwt, acl_file_uuid).await?;
    assert_eq!(bob_dl_resp.status(), StatusCode::OK);
    assert_eq!(bob_dl_resp.bytes().await?.as_ref(), acl_pdf_bytes);

    // Read-only bob blocked from all mutations
    env.tool_err(
        bob_jwt,
        "save_record",
        json!({
            "id": acl_document_id,
            "expected_revision": 2,
            "body": "unauthorized edit",
            "reason": "should fail"
        }),
        "WRITE_ACCESS_DENIED",
    )
    .await?;
    reader
        .put_status(
            "/api/content/records/sensitive",
            shown([(&acl_document_id, 2)], json!({ "sensitive": true })),
            StatusCode::FORBIDDEN,
        )
        .await?;
    env.tool_err(
        bob_jwt,
        "manage_record",
        json!({
            "action": "archive",
            "ids": [acl_document_id],
            "reason": "should fail"
        }),
        "OWNER_ACCESS_REQUIRED",
    )
    .await?;
    env.tool_err(
        bob_jwt,
        "manage_record",
        json!({
            "action": "archive",
            "ids": [acl_file_id],
            "reason": "should fail"
        }),
        "OWNER_ACCESS_REQUIRED",
    )
    .await?;
    env.tool_err(
        bob_jwt,
        "manage_record",
        json!({
            "action": "move_space",
            "ids": [acl_document_id],
            "target_space": "family",
            "reason": "should fail"
        }),
        "OWNER_ACCESS_REQUIRED",
    )
    .await?;
    env.tool_err(
        bob_jwt,
        "create_upload_link",
        json!({ "reason": "test", "document_id": acl_document_id }),
        "WRITE_ACCESS_DENIED",
    )
    .await?;
    env.tool_err(
        bob_jwt,
        "manage_record_access",
        json!({
            "id": acl_document_id,
            "action": "add_member",
            "member": env.kid_role,
            "role": "read",
            "reason": "readonly cannot share"
        }),
        "OWNER_ACCESS_REQUIRED",
    )
    .await?;

    // Post-mint demotion test on /u/{tok}
    env.tool_ok(
        alice_jwt,
        "manage_record_access",
        json!({
            "id": acl_document_id,
            "action": "set_member_role",
            "member": env.bob_role,
            "role": "write",
            "reason": "temporarily grant write"
        }),
    )
    .await?;
    // A writer's key on this document is the writer's own. The owner's save under the same key
    // stays private.
    let shared = env
        .tool_ok(bob_jwt, "get_record", json!({ "id": acl_document_id }))
        .await?;
    let keyed = env
        .tool_ok(
            bob_jwt,
            "save_record",
            json!({
                "id": acl_document_id,
                "expected_revision": shared["revision"],
                "external_key": "journal",
                "reason": "set my own key"
            }),
        )
        .await?;
    assert_eq!(keyed["outcome"], "updated");
    assert_eq!(keyed["external_key"], "journal");
    assert_eq!(keyed["version"], shared["version"]);
    let seen = env
        .tool_ok(alice_jwt, "get_record", json!({ "id": acl_document_id }))
        .await?;
    assert!(seen.get("external_key").is_none(), "{seen}");
    let private = env
        .tool_ok(
            alice_jwt,
            "save_record",
            json!({
                "title": "Journal",
                "body": "for my eyes only",
                "external_key": "journal",
                "reason": "private save"
            }),
        )
        .await?;
    assert_eq!(private["outcome"], "created");
    env.tool_err(
        bob_jwt,
        "get_record",
        json!({ "id": private["id"] }),
        "NOT_FOUND",
    )
    .await?;
    let bob_minted_ul = env
        .tool_ok(
            bob_jwt,
            "create_upload_link",
            json!({ "document_id": acl_document_id, "reason": "minted while write" }),
        )
        .await?;
    let bob_upload_url = json_str(&bob_minted_ul, "upload_url")?.to_string();

    env.tool_ok(
        alice_jwt,
        "manage_record_access",
        json!({
            "id": acl_document_id,
            "action": "set_member_role",
            "member": env.bob_role,
            "role": "read",
            "reason": "demote back to read"
        }),
    )
    .await?;
    assert_eq!(
        env.http.get(&bob_upload_url).send().await?.status(),
        StatusCode::FORBIDDEN,
        "GET /u/{{tok}} must fail with 403 after demotion to read"
    );
    let blocked_mp = build_multipart_body(
        boundary,
        &[("description", "Blocked post-demotion upload")],
        Some((
            "file",
            "blocked.pdf",
            "application/pdf",
            b"%PDF-1.4\n%must-never-be-written-to-blob-store\n%%EOF\n",
        )),
    );
    assert_eq!(
        env.post_multipart(&bob_upload_url, boundary, blocked_mp)
            .await?
            .status(),
        StatusCode::FORBIDDEN,
        "POST /u/{{tok}} must fail fast with 403 after demotion to read"
    );
    let acl_after_blocked_ul = env
        .tool_ok(alice_jwt, "get_record", json!({ "id": acl_document_id }))
        .await?;
    assert_eq!(json_arr(&acl_after_blocked_ul, "files")?.len(), 1);

    // Read-capped circle link
    env.tool_ok(
        alice_jwt,
        "manage_record_access",
        json!({
            "id": acl_document_id,
            "action": "remove_member",
            "member": env.bob_role,
            "reason": "remove direct share before testing circle read cap"
        }),
    )
    .await?;
    env.tool_ok(
        alice_jwt,
        "manage_record_access",
        json!({
            "id": acl_document_id,
            "action": "link_circle",
            "circle": "family",
            "access": "read",
            "reason": "link family read-only"
        }),
    )
    .await?;

    let bob_capped_get = env
        .tool_ok(bob_jwt, "get_record", json!({ "id": acl_document_id }))
        .await?;
    assert_eq!(bob_capped_get["my_access"], "read");
    env.tool_err(
        bob_jwt,
        "save_record",
        json!({
            "id": acl_document_id,
            "expected_revision": 2,
            "body": "blocked by circle read cap",
            "reason": "should fail"
        }),
        "WRITE_ACCESS_DENIED",
    )
    .await?;

    env.tool_ok(
        alice_jwt,
        "manage_record_access",
        json!({
            "id": acl_document_id,
            "action": "set_circle_access",
            "circle": "family",
            "access": "write",
            "reason": "upgrade family link to write"
        }),
    )
    .await?;
    let bob_edited = env
        .tool_ok(
            bob_jwt,
            "save_record",
            json!({
                "id": acl_document_id,
                "expected_revision": 2,
                "body": "Version 3 edited by bob via write circle link.",
                "reason": "bob edit via circle"
            }),
        )
        .await?;
    assert_eq!(bob_edited["version"], 3);

    env.tool_ok(
        alice_jwt,
        "manage_record_access",
        json!({
            "id": acl_document_id,
            "action": "unlink_circle",
            "circle": "family",
            "reason": "revoke family link"
        }),
    )
    .await?;
    env.tool_err(
        bob_jwt,
        "get_record",
        json!({ "id": acl_document_id }),
        "NOT_FOUND",
    )
    .await?;

    // 10.5 Archived documents cannot be shared
    env.tool_err(
        alice_jwt,
        "manage_record_access",
        json!({
            "id": priv_document_id,
            "action": "add_member",
            "member": env.bob_role,
            "role": "read",
            "reason": "cannot share archived document"
        }),
        "DOCUMENT_ARCHIVED",
    )
    .await?;
    env.tool_err(
        alice_jwt,
        "manage_record_access",
        json!({
            "id": priv_document_id,
            "action": "link_circle",
            "circle": "family",
            "access": "read",
            "reason": "cannot link archived document"
        }),
        "DOCUMENT_ARCHIVED",
    )
    .await?;

    // 10.6 Sole-owner auto-detach on circle removal
    env.tool_ok(
        alice_jwt,
        "manage_circle",
        json!({
            "action": "create",
            "circle": "collab",
            "description": "Temporary collaboration circle",
            "auto_co_own": false,
            "reason": "create collab circle"
        }),
    )
    .await?;
    env.tool_ok(
        alice_jwt,
        "manage_circle",
        json!({
            "action": "add_member",
            "circle": "collab",
            "member": env.bob_role,
            "role": "write",
            "reason": "invite bob to collab"
        }),
    )
    .await?;

    let bob_collab_doc = env
        .tool_ok(
            bob_jwt,
            "save_record",
            json!({
                "space": "collab",
                "title": "Bob Collab Notes",
                "body": "Owned solely by bob and linked to collab.",
                "tags": ["collab"],
                "reason": "bob creates doc in collab"
            }),
        )
        .await?;
    let bob_collab_id = json_str(&bob_collab_doc, "id")?.to_string();

    let alice_sees_collab = env
        .tool_ok(alice_jwt, "get_record", json!({ "id": bob_collab_id }))
        .await?;
    assert_eq!(alice_sees_collab["my_access"], "write");

    let refused = env
        .tool_err(
            alice_jwt,
            "manage_circle",
            json!({
                "action": "remove_member",
                "circle": "collab",
                "member": env.bob_role,
                "reason": "remove bob from collab"
            }),
            "PERSON_REQUIRED",
        )
        .await?;
    // The page names what leaves the circle with him.
    let change = env.alice_web().await?.answer_change(&refused, true).await?;
    let leaving = json_arr(&change, "records")?;
    assert_eq!(leaving.len(), 1, "{change}");
    assert_eq!(leaving[0]["id"], bob_collab_id, "{change}");
    assert_eq!(json_arr(&change, "lasting")?.len(), 1, "{change}");

    let bob_keeps_doc = env
        .tool_ok(bob_jwt, "get_record", json!({ "id": bob_collab_id }))
        .await?;
    assert_eq!(bob_keeps_doc["my_access"], "owner");
    assert_eq!(bob_keeps_doc["space"], env.bob_role);
    assert_eq!(json_arr(&bob_keeps_doc, "circles")?.len(), 0);
    env.tool_err(
        alice_jwt,
        "get_record",
        json!({ "id": bob_collab_id }),
        "NOT_FOUND",
    )
    .await?;

    // 10.7 Write (non-owner) circle member can link_circle own doc & orient surfaces it
    let kid_doc = env
        .tool_ok(
            kid_jwt,
            "save_record",
            json!({
                "title": "Kid School Project",
                "body": "Owned by kid, linked into family circle by a write (non-owner) circle member.",
                "tags": ["school"],
                "reason": "kid creates personal doc"
            }),
        )
        .await?;
    let kid_doc_id = json_str(&kid_doc, "id")?.to_string();

    env.tool_ok(
        kid_jwt,
        "manage_record_access",
        json!({
            "id": kid_doc_id,
            "action": "link_circle",
            "circle": "family",
            "access": "write",
            "reason": "write circle member links own doc to family"
        }),
    )
    .await?;

    let alice_orient_fam = env
        .tool_ok(alice_jwt, "orient", json!({ "space": "family" }))
        .await?;
    assert!(
        json_arr(&alice_orient_fam, "recent_documents")?
            .iter()
            .any(|document| document["id"] == kid_doc_id),
        "orient(space: family) must include documents linked to family via document_circles"
    );

    Ok(())
}

/// 2-Tier MCP File Uploads (`upload_file` + `PUT /u/{tok}/raw`)
pub async fn mcp_uploads(
    env: &TestServer,
    alice_jwt: &str,
    bob_jwt: &str,
    kid_jwt: &str,
    family_document_id: &str,
    archived_document_id: &str,
) -> Result<()> {
    let up_document = env
        .tool_ok(
            alice_jwt,
            "save_record",
            json!({
                "title": "MCP Direct & Raw Upload Target",
                "body": "Container for Flow 11 2-tier upload E2E checks.",
                "tags": ["uploads"],
                "reason": "create Flow 11 target document"
            }),
        )
        .await?;
    let up_document_id = json_str(&up_document, "id")?.to_string();

    env.tool_ok(
        alice_jwt,
        "manage_record_access",
        json!({
            "id": up_document_id,
            "action": "add_member",
            "member": env.bob_role,
            "role": "read",
            "reason": "grant bob read access for upload checks"
        }),
    )
    .await?;

    // Count distinct prepared statements on the same connection. Full read scope
    // must not add a document title lookup to the privilege and parent checks.
    {
        use myctx_records::files::place::PlaceRequest;
        use sqlx::Connection as _;

        let mut tx = env.begin_user_tx(env.alice_id).await?;
        tx.clear_cached_statements().await?;
        let place = PlaceRequest {
            attach_to: Some(myctx_types::RecordUuid::parse(&up_document_id)?),
            ..PlaceRequest::default()
        };
        place.resolve_in_tx(&mut tx).await?;
        let statements = tx.cached_statements_size();
        assert!(
            (1..=2).contains(&statements),
            "unexpected upload preflight statement count: {statements}"
        );
        tx.rollback().await?;
    }

    // 11.1 `upload_file` with `content_text`
    let text_payload = "Hello from MCP direct upload!\nLine 2 with UTF-8: привет.";
    let up_txt = env
        .tool_ok(
            alice_jwt,
            "upload_file",
            json!({
                "document_id": up_document_id,
                "filename": "notes.txt",
                "content_text": text_payload,
                "description": "Direct UTF-8 notes",
                "reason": "attach text notes via upload_file"
            }),
        )
        .await?;
    assert_eq!(up_txt["document_id"], up_document_id);
    assert_eq!(up_txt["space"], env.alice_space);
    assert_eq!(up_txt["filename"], "notes.txt");
    assert_eq!(up_txt["mime_type"], "text/plain");
    assert_eq!(up_txt["storage"], "blob");
    assert_eq!(up_txt["size_bytes"], text_payload.len() as u64);
    assert_eq!(up_txt["version"], 1);
    assert_eq!(up_txt["sensitive"], false);
    let txt_checksum = json_str(&up_txt, "checksum")?;
    assert_eq!(txt_checksum.len(), 64);
    assert!(up_txt.get("external_uri").is_none());
    let txt_dl = env
        .download_raw(alice_jwt, json_uuid(&up_txt, "id")?)
        .await?;
    assert_eq!(txt_dl.status(), StatusCode::OK);
    assert_eq!(txt_dl.bytes().await?.as_ref(), text_payload.as_bytes());

    // 11.2 `upload_file` with `content_base64` (PDF + PNG magic-byte sniff) + `replace_file_id`
    let pdf_v1_bytes = b"%PDF-1.4\n%flow11-direct-pdf-v1\n%%EOF\n";
    let up_pdf1 = env
        .tool_ok(
            alice_jwt,
            "upload_file",
            json!({
                "document_id": up_document_id,
                "filename": "scan-v1.pdf",
                "content_base64": B64_STD.encode(pdf_v1_bytes),
                "description": "Initial PDF scan",
                "reason": "attach pdf v1 via upload_file"
            }),
        )
        .await?;
    assert_eq!(up_pdf1["mime_type"], "application/pdf");
    assert_eq!(up_pdf1["size_bytes"], pdf_v1_bytes.len() as u64);
    let pdf_v1_id = json_str(&up_pdf1, "id")?.to_string();
    let pdf_v1_uuid = Uuid::parse_str(&pdf_v1_id)?;

    let up_png = env
        .tool_ok(
            alice_jwt,
            "upload_file",
            json!({
                "document_id": up_document_id,
                "filename": "tiny.png",
                "content_base64": B64_URL.encode(TINY_PNG),
                "reason": "attach png via upload_file"
            }),
        )
        .await?;
    assert_eq!(up_png["mime_type"], "image/png");
    assert_eq!(up_png["size_bytes"], TINY_PNG.len() as u64);

    let pdf_v2_bytes = b"%PDF-1.4\n%flow11-direct-pdf-v2-replacement\n%%EOF\n";
    let up_pdf2 = env
        .tool_ok(
            alice_jwt,
            "upload_file",
            json!({
                "filename": "scan-v2.pdf",
                "content_base64": B64_STD.encode(pdf_v2_bytes),
                "replace_file_id": pdf_v1_id,
                "expected_revision": up_pdf1["revision"],
                "reason": "replace scan v1 with v2"
            }),
        )
        .await?;
    // It is the same file with the same name and description, and a new version.
    assert_eq!(up_pdf2["id"], pdf_v1_id);
    assert_eq!(up_pdf2["version"], 2);
    assert_eq!(up_pdf2["filename"], "scan-v1.pdf");
    assert_eq!(up_pdf2["description"], "Initial PDF scan");
    assert_eq!(up_pdf2["mime_type"], "application/pdf");
    assert_eq!(up_pdf2["size_bytes"], pdf_v2_bytes.len() as u64);

    let up_document_got = env
        .tool_ok(alice_jwt, "get_record", json!({ "id": up_document_id }))
        .await?;
    let active_names: Vec<&str> = json_arr(&up_document_got, "files")?
        .iter()
        .filter_map(|f| f["filename"].as_str())
        .collect();
    assert_eq!(active_names.len(), 3);
    assert!(active_names.contains(&"notes.txt"));
    assert!(active_names.contains(&"tiny.png"));
    assert!(active_names.contains(&"scan-v1.pdf"));

    // The file opens with its current contents, and the earlier version stays.
    let v1_version = json_uuid(&up_pdf1, "version_id")?;
    for (id, bytes) in [
        (pdf_v1_uuid, pdf_v2_bytes.as_slice()),
        (v1_version, pdf_v1_bytes),
    ] {
        let dl = env.download_raw(alice_jwt, id).await?;
        assert_eq!(dl.status(), StatusCode::OK);
        assert_eq!(dl.bytes().await?.as_ref(), bytes);
    }

    // 11.3 `upload_file` rejection cases - ALL must leave zero new blobs on disk!
    let blobs_before_rejects = count_disk_blobs(&env.blob_dir);

    let oversized_err = env
        .tool_err(
            alice_jwt,
            "upload_file",
            json!({
                "document_id": up_document_id,
                "filename": "too-big.txt",
                "content_text": "x".repeat(1_048_577),
                "reason": "oversized direct upload must fail"
            }),
            "INVALID_INPUT",
        )
        .await?;
    assert!(
        json_str(&oversized_err["error"], "message")?.contains("create_upload_link"),
        "oversized upload_file error must suggest create_upload_link, got {oversized_err}"
    );

    env.tool_err(
        alice_jwt,
        "upload_file",
        json!({
            "filename": "missing-repl.txt",
            "content_text": "unique-never-stored-missing-repl",
            "replace_file_id": Uuid::now_v7().to_string(),
            "expected_revision": 1,
            "reason": "missing replace_file_id must fail"
        }),
        "NOT_FOUND",
    )
    .await?;
    // It needs the revision that the assistant saw, and keeps its place and description.
    for (extra, revision, code) in [
        (json!({}), json!(null), "INVALID_INPUT"),
        (json!({}), up_pdf1["revision"].clone(), "VERSION_CONFLICT"),
        (
            json!({"document_id": up_document_id}),
            up_pdf2["revision"].clone(),
            "INVALID_INPUT",
        ),
        (
            json!({"description": "Other"}),
            up_pdf2["revision"].clone(),
            "INVALID_INPUT",
        ),
        (
            json!({"sensitive": true}),
            up_pdf2["revision"].clone(),
            "INVALID_INPUT",
        ),
    ] {
        let mut args = json!({
            "filename": "refused.txt", "content_text": "unique-never-stored-refused",
            "replace_file_id": pdf_v1_id, "expected_revision": revision, "reason": "must fail"
        });
        args.as_object_mut()
            .context("arguments")?
            .extend(extra.as_object().context("extra")?.clone());
        env.tool_err(alice_jwt, "upload_file", args, code).await?;
    }
    env.tool_err(
        bob_jwt,
        "upload_file",
        json!({
            "document_id": up_document_id,
            "filename": "ro-blocked.txt",
            "content_text": "unique-never-stored-readonly-user",
            "reason": "read-only user cannot upload_file"
        }),
        "WRITE_ACCESS_DENIED",
    )
    .await?;
    env.tool_err(
        alice_jwt,
        "upload_file",
        json!({
            "document_id": archived_document_id,
            "filename": "archived-blocked.txt",
            "content_text": "unique-never-stored-archived-document",
            "reason": "archived document cannot accept upload_file"
        }),
        "DOCUMENT_ARCHIVED",
    )
    .await?;
    env.tool_err(
        kid_jwt,
        "upload_file",
        json!({
            "document_id": family_document_id,
            "filename": "kid-blocked.txt",
            "content_text": "unique-never-stored-non-vault-user",
            "reason": "non-vault scope cannot upload_file"
        }),
        "INSUFFICIENT_SCOPE",
    )
    .await?;

    assert_eq!(
        count_disk_blobs(&env.blob_dir),
        blobs_before_rejects,
        "rejected upload_file calls must write zero orphan blobs to disk"
    );

    // 11.4 `PUT /u/{tok}/raw`: Origin CSRF rejection, streaming binary upload, replay, post-mint demotion
    let raw_ul_link = env
        .tool_ok(
            alice_jwt,
            "create_upload_link",
            json!({
                "document_id": up_document_id,
                "description": "Default desc",
                "reason": "mint link for PUT /u/{tok}/raw"
            }),
        )
        .await?;
    let raw_put_url = json_str(&raw_ul_link, "raw_upload_url")?.to_string();
    assert_eq!(
        raw_put_url,
        format!("{}/raw", json_str(&raw_ul_link, "upload_url")?)
    );

    let raw_pdf_bytes = b"%PDF-1.4\n%flow11-raw-put-streamed-binary-payload-9876543210\n%%EOF\n";

    let origin_put = env
        .http
        .put(&raw_put_url)
        .header(header::ORIGIN, "https://evil.example")
        .header("x-filename", "raw-scan.pdf")
        .header("x-description", "Should be rejected")
        .body(raw_pdf_bytes.as_slice())
        .send()
        .await?;
    assert_eq!(
        origin_put.status(),
        StatusCode::FORBIDDEN,
        "PUT /u/{{tok}}/raw with Origin header must return 403"
    );

    // An empty stream fails after reserving the link. The same link must
    // still accept a retry, with an explicit header overriding the query.
    let retry_url = format!("{raw_put_url}?filename=fallback.pdf");
    let empty = env.http.put(&retry_url).body("").send().await?;
    assert_eq!(empty.status(), StatusCode::BAD_REQUEST);

    let description = "x".repeat(2000);
    let ok_raw_put = env
        .http
        .put(&retry_url)
        .header("x-filename", "raw-scan.pdf")
        .header("x-description", &description)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .body(raw_pdf_bytes.as_slice())
        .send()
        .await?;
    assert_eq!(ok_raw_put.status(), StatusCode::CREATED);
    assert_eq!(header_str(&ok_raw_put, &header::CACHE_CONTROL)?, "no-store");
    assert_eq!(
        header_str(&ok_raw_put, &header::X_CONTENT_TYPE_OPTIONS)?,
        "nosniff"
    );
    let raw_put_json: serde_json::Value = ok_raw_put.json().await?;
    assert_eq!(raw_put_json["document_id"], up_document_id);
    assert_eq!(raw_put_json["space"], env.alice_space);
    assert_eq!(raw_put_json["filename"], "raw-scan.pdf");
    assert_eq!(raw_put_json["description"], description);
    assert_eq!(raw_put_json["mime_type"], "application/pdf");
    assert_eq!(raw_put_json["size_bytes"], raw_pdf_bytes.len() as u64);
    let raw_put_sha = json_str(&raw_put_json, "checksum")?;
    assert_eq!(raw_put_sha.len(), 64);
    assert!(raw_put_json.get("external_uri").is_none());
    let raw_put_file_uuid = json_uuid(&raw_put_json, "file_id")?;

    let replay_raw_put = env
        .http
        .put(&raw_put_url)
        .header("x-filename", "raw-scan.pdf")
        .body(raw_pdf_bytes.as_slice())
        .send()
        .await?;
    assert!(
        matches!(
            replay_raw_put.status(),
            StatusCode::GONE | StatusCode::NOT_FOUND | StatusCode::CONFLICT
        ),
        "replaying consumed PUT /u/{{tok}}/raw must fail, got {}",
        replay_raw_put.status()
    );

    let raw_put_dl = env.download_raw(alice_jwt, raw_put_file_uuid).await?;
    assert_eq!(raw_put_dl.status(), StatusCode::OK);
    assert_eq!(raw_put_dl.bytes().await?.as_ref(), raw_pdf_bytes);

    // Post-mint demotion on PUT /u/{tok}/raw
    env.tool_ok(
        alice_jwt,
        "manage_record_access",
        json!({
            "id": up_document_id,
            "action": "set_member_role",
            "member": env.bob_role,
            "role": "write",
            "reason": "grant bob write to mint raw upload link"
        }),
    )
    .await?;
    let bob_raw_link = env
        .tool_ok(
            bob_jwt,
            "create_upload_link",
            json!({ "document_id": up_document_id, "reason": "bob mints link before demotion" }),
        )
        .await?;
    let bob_raw_put_url = json_str(&bob_raw_link, "raw_upload_url")?.to_string();

    env.tool_ok(
        alice_jwt,
        "manage_record_access",
        json!({
            "id": up_document_id,
            "action": "set_member_role",
            "member": env.bob_role,
            "role": "read",
            "reason": "demote bob to read before PUT /u/{tok}/raw"
        }),
    )
    .await?;

    let blobs_before_demoted_raw = count_disk_blobs(&env.blob_dir);
    let demoted_raw_put = env
        .http
        .put(&bob_raw_put_url)
        .header("x-filename", "demoted-raw.pdf")
        .body(b"%PDF-1.4\n%unique-demoted-raw-put-must-never-hit-disk\n%%EOF\n".as_slice())
        .send()
        .await?;
    assert_eq!(
        demoted_raw_put.status(),
        StatusCode::FORBIDDEN,
        "demoted read-only user must get 403 on PUT /u/{{tok}}/raw"
    );
    assert_eq!(
        count_disk_blobs(&env.blob_dir),
        blobs_before_demoted_raw,
        "demoted PUT /u/{{tok}}/raw must write zero orphan blobs"
    );

    Ok(())
}

pub async fn family_documents(env: &TestServer, alice_jwt: &str) -> Result<(String, String)> {
    let dossier_res = env
        .tool_ok(
            alice_jwt,
            "save_record",
            json!({
                "space": "family",
                "title": "I-485 Dossier",
                "body": "Green card filing packet.",
                "tags": ["immigration"],
                "external_key": "e2e-dossier-i485",
                "reason": "create dossier for document_links test"
            }),
        )
        .await?;
    let dossier_id = json_str(&dossier_res, "id")?.to_string();

    let exhibit_res = env
        .tool_ok(
            alice_jwt,
            "save_record",
            json!({
                "space": "family",
                "title": "Joint Lease 2026",
                "body": "Bona fide marriage evidence.",
                "tags": ["housing"],
                "external_key": "e2e-exhibit-lease",
                "reason": "create exhibit for document_links test"
            }),
        )
        .await?;
    let exhibit_id = json_str(&exhibit_res, "id")?.to_string();

    Ok((dossier_id, exhibit_id))
}

/// Members of a circle keep their own keys. A save under a key that another member uses there is
/// refused, names the document and leaves it alone.
pub async fn keys_in_a_circle(env: &TestServer, alice_jwt: &str, bob_jwt: &str) -> Result<()> {
    let (dossier_id, _) = family_documents(env, alice_jwt).await?;
    let mut save = json!({
        "space": "family",
        "title": "Bob's Dossier",
        "body": "from bob",
        "external_key": "e2e-dossier-i485",
        "reason": "same key, other member"
    });
    let refused = env
        .tool_err(
            bob_jwt,
            "save_record",
            save.clone(),
            "EXTERNAL_KEY_CONFLICT",
        )
        .await?;
    let details = &refused["error"]["details"];
    assert_eq!(details["document_id"], dossier_id);
    assert_eq!(details["revision"], 1);
    assert_eq!(details["readable_by"]["circles"], json!(["family"]));
    assert!(json_str(&refused["error"], "message")?.contains(&dossier_id));

    // Reading by the key still works for every member.
    let read = env
        .tool_ok(
            bob_jwt,
            "get_record",
            json!({ "space": "family", "external_key": "e2e-dossier-i485" }),
        )
        .await?;
    assert_eq!(read["id"], dossier_id);
    assert_eq!(read["title"], "I-485 Dossier");

    // Bob takes the key for himself, and then his saves update the document.
    env.tool_ok(
        bob_jwt,
        "save_record",
        json!({
            "id": dossier_id,
            "expected_revision": 1,
            "external_key": "e2e-dossier-i485",
            "reason": "use the same document"
        }),
    )
    .await?;
    let updated = env.tool_ok(bob_jwt, "save_record", save.clone()).await?;
    assert_eq!(updated["id"], dossier_id);
    assert_eq!(updated["outcome"], "updated");

    // Clearing the key is his own business too.
    let cleared = env
        .tool_ok(
            bob_jwt,
            "save_record",
            json!({
                "id": dossier_id,
                "expected_revision": updated["revision"],
                "clear_fields": ["external_key"],
                "reason": "stop using the key"
            }),
        )
        .await?;
    assert!(cleared.get("external_key").is_none(), "{cleared}");
    env.tool_err(
        bob_jwt,
        "save_record",
        save.clone(),
        "EXTERNAL_KEY_CONFLICT",
    )
    .await?;

    // The key also stays taken for Bob while the document is archived, and after it left the circle, because he can
    // still find it.
    let manage = |action: &str, target: Option<&str>| {
        let call = json!({
            "ids": [dossier_id], "action": action, "target_space": target, "reason": "test"
        });
        env.tool_ok(alice_jwt, "manage_record", call)
    };
    manage("archive", None).await?;
    let refused = env
        .tool_err(
            bob_jwt,
            "save_record",
            save.clone(),
            "EXTERNAL_KEY_CONFLICT",
        )
        .await?;
    let details = &refused["error"]["details"];
    assert_eq!(details["document_id"], dossier_id);
    assert_eq!(details["archived"], true);
    manage("restore", None).await?;
    let share = json!({
        "id": dossier_id, "action": "add_member", "member": env.bob_role, "role": "read", "reason": "test"
    });
    env.tool_ok(alice_jwt, "manage_record_access", share)
        .await?;
    manage("move_space", Some(&env.alice_role)).await?;
    let refused = env
        .tool_err(
            bob_jwt,
            "save_record",
            save.clone(),
            "EXTERNAL_KEY_CONFLICT",
        )
        .await?;
    let details = &refused["error"]["details"];
    assert_eq!(details["document_id"], dossier_id);
    assert_eq!(details["space"], env.alice_role);

    // Two first saves under one key end up in one document.
    save["external_key"] = json!("bob-first-save");
    save["space"] = json!(env.bob_role);
    let (one, two) = tokio::join!(
        env.tool_ok(bob_jwt, "save_record", save.clone()),
        env.tool_ok(bob_jwt, "save_record", save.clone())
    );
    let (one, two) = (one?, two?);
    assert_eq!(one["id"], two["id"]);
    let mut outcomes = [json_str(&one, "outcome")?, json_str(&two, "outcome")?];
    outcomes.sort_unstable();
    assert_eq!(outcomes, ["created", "unchanged"]);

    // From two members of a circle, one creates the document and the other is told about it.
    save["external_key"] = json!("both-first-save");
    save["space"] = json!("family");
    let (one, two) = tokio::join!(
        env.call_tool(alice_jwt, "save_record", save.clone()),
        env.call_tool(bob_jwt, "save_record", save.clone())
    );
    let ((one_failed, one, _), (two_failed, two, _)) = (one?, two?);
    assert_ne!(one_failed, two_failed, "{one} {two}");
    let (created, refused) = if one_failed { (two, one) } else { (one, two) };
    assert_eq!(refused["error"]["details"]["document_id"], created["id"]);

    // Bob keyed Alice's document while he could edit it. Once he can only read it, his next save
    // makes a new document and takes the key along.
    let shared = env
        .tool_ok(
            alice_jwt,
            "save_record",
            json!({ "space": "family", "title": "Trip", "body": "Alice's", "reason": "plan a trip" }),
        )
        .await?;
    env.tool_ok(
        bob_jwt,
        "save_record",
        json!({
            "id": shared["id"],
            "expected_revision": 1,
            "external_key": "trip",
            "reason": "use my own key"
        }),
    )
    .await?;
    env.tool_ok(
        alice_jwt,
        "manage_record_access",
        json!({
            "id": shared["id"],
            "action": "set_circle_access",
            "circle": "family",
            "access": "read",
            "reason": "final version"
        }),
    )
    .await?;
    save["external_key"] = json!("trip");
    let own = env.tool_ok(bob_jwt, "save_record", save.clone()).await?;
    assert_eq!(own["outcome"], "created");
    assert_ne!(own["id"], shared["id"]);
    let again = env.tool_ok(bob_jwt, "save_record", save).await?;
    assert_eq!(again["id"], own["id"]);
    Ok(())
}

pub async fn document_links(env: &TestServer, alice_jwt: &str, bob_jwt: &str) -> Result<()> {
    let (dossier_id, exhibit_id) = family_documents(env, alice_jwt).await?;
    let old_doc_res = env
        .tool_ok(
            alice_jwt,
            "save_record",
            json!({
                "space": "family",
                "title": "Old Lease 2024",
                "body": "Superseded lease.",
                "tags": ["housing"],
                "reason": "create superseded doc"
            }),
        )
        .await?;
    let old_doc_id = json_str(&old_doc_res, "id")?.to_string();
    env.tool_ok(
        alice_jwt,
        "manage_record",
        json!({
            "action": "archive",
            "ids": [old_doc_id],
            "reason": "archive superseded lease"
        }),
    )
    .await?;

    let alice_priv_link_res = env
        .tool_ok(
            alice_jwt,
            "save_record",
            json!({
                "title": "Alice Private Immigration Notes",
                "body": "Strictly private notes.",
                "tags": ["private"],
                "reason": "create private doc for two-sided RLS link check"
            }),
        )
        .await?;
    let alice_priv_link_id = json_str(&alice_priv_link_res, "id")?.to_string();
    let alice_priv_link_uuid = Uuid::parse_str(&alice_priv_link_id)?;

    let ro_target_res = env
        .tool_ok(
            alice_jwt,
            "save_record",
            json!({
                "title": "Read-Only Reference Doc",
                "body": "Shared read-only with Bob.",
                "tags": ["reference"],
                "reason": "create read-only target for document_links test"
            }),
        )
        .await?;
    let ro_target_id = json_str(&ro_target_res, "id")?.to_string();
    env.tool_ok(
        alice_jwt,
        "manage_record_access",
        json!({
            "id": ro_target_id,
            "action": "add_member",
            "member": env.bob_role,
            "role": "read",
            "reason": "share read-only with bob"
        }),
    )
    .await?;

    let bob_priv_link_res = env
        .tool_ok(
            bob_jwt,
            "save_record",
            json!({
                "title": "Bob Checklist",
                "body": "Bob private checklist referencing read-only doc.",
                "tags": ["checklist"],
                "reason": "create bob writable doc"
            }),
        )
        .await?;
    let bob_priv_link_id = json_str(&bob_priv_link_res, "id")?.to_string();

    // 12.1 Unlinked document omits `links` key completely on get_record
    let unlinked_got = env
        .tool_ok(alice_jwt, "get_record", json!({ "id": dossier_id }))
        .await?;
    assert!(
        unlinked_got.get("links").is_none(),
        "unlinked document must omit `links` key completely, got {unlinked_got}"
    );

    // 12.2 Canonical relations, idempotent upsert, bidirectional outgoing/incoming
    let link1 = env
        .tool_ok(
            alice_jwt,
            "manage_record_links",
            json!({
                "action": "link",
                "from_id": exhibit_id,
                "to_id": dossier_id,
                "relation": "evidence_for",
                "note": "Exhibit A",
                "reason": "link lease as dossier evidence"
            }),
        )
        .await?;
    assert_eq!(link1["action"], "link");
    assert_eq!(link1["relation"], "evidence_for");
    assert_eq!(link1["note"], "Exhibit A");
    assert_eq!(link1["changed"], true);

    let link1_noop = env
        .tool_ok(
            alice_jwt,
            "manage_record_links",
            json!({
                "action": "link",
                "from_id": exhibit_id,
                "to_id": dossier_id,
                "relation": "evidence_for",
                "note": "Exhibit A",
                "reason": "idempotent replay"
            }),
        )
        .await?;
    assert_eq!(link1_noop["changed"], false);

    let link1_upd = env
        .tool_ok(
            alice_jwt,
            "manage_record_links",
            json!({
                "action": "link",
                "from_id": exhibit_id,
                "to_id": dossier_id,
                "relation": "evidence_for",
                "note": "Exhibit A (certified copy)",
                "reason": "clarify exhibit note"
            }),
        )
        .await?;
    assert_eq!(link1_upd["changed"], true);
    assert_eq!(link1_upd["note"], "Exhibit A (certified copy)");

    assert_eq!(
        env.tool_ok(
            alice_jwt,
            "manage_record_links",
            json!({
                "action": "link",
                "from_id": exhibit_id,
                "to_id": dossier_id,
                "relation": "part_of",
                "reason": "part of dossier"
            }),
        )
        .await?["changed"],
        true
    );
    assert_eq!(
        env.tool_ok(
            alice_jwt,
            "manage_record_links",
            json!({
                "action": "link",
                "from_id": exhibit_id,
                "to_id": old_doc_id,
                "relation": "supersedes",
                "note": "Renewed for 2026",
                "reason": "link renewed lease to archived old lease"
            }),
        )
        .await?["changed"],
        true
    );
    assert_eq!(
        env.tool_ok(
            alice_jwt,
            "manage_record_links",
            json!({
                "action": "link",
                "from_id": dossier_id,
                "to_id": exhibit_id,
                "relation": "related_to",
                "reason": "cross-reference exhibit"
            }),
        )
        .await?["changed"],
        true
    );

    let exhibit_got = env
        .tool_ok(alice_jwt, "get_record", json!({ "id": exhibit_id }))
        .await?;
    let ex_out = json_arr(&exhibit_got["links"], "outgoing")?;
    let ex_in = json_arr(&exhibit_got["links"], "incoming")?;
    assert_eq!(ex_out.len(), 3);
    assert!(ex_out.iter().any(|l| l["id"] == dossier_id
        && l["relation"] == "evidence_for"
        && l["note"] == "Exhibit A (certified copy)"
        && l.get("archived_at").is_none()));
    assert!(
        ex_out
            .iter()
            .any(|l| l["id"] == dossier_id && l["relation"] == "part_of")
    );
    assert!(ex_out.iter().any(|l| l["id"] == old_doc_id
        && l["relation"] == "supersedes"
        && l["archived_at"].is_string()));
    assert_eq!(ex_in.len(), 1);
    assert_eq!(ex_in[0]["id"], dossier_id);
    assert_eq!(ex_in[0]["relation"], "related_to");

    // 12.3 Two-sided privacy-safe RLS on get_record & context.audit_log
    env.tool_ok(
        alice_jwt,
        "manage_record_links",
        json!({
            "action": "link",
            "from_id": alice_priv_link_id,
            "to_id": dossier_id,
            "relation": "related_to",
            "note": "PRIVATE-ALICE-NOTE-OUT",
            "reason": "private to shared link"
        }),
    )
    .await?;
    env.tool_ok(
        alice_jwt,
        "manage_record_links",
        json!({
            "action": "link",
            "from_id": dossier_id,
            "to_id": alice_priv_link_id,
            "relation": "evidence_for",
            "note": "PRIVATE-ALICE-NOTE-IN",
            "reason": "shared to private link"
        }),
    )
    .await?;

    let alice_dossier_got = env
        .tool_ok(alice_jwt, "get_record", json!({ "id": dossier_id }))
        .await?;
    assert!(
        json_arr(&alice_dossier_got["links"], "outgoing")?
            .iter()
            .any(|l| l["id"] == alice_priv_link_id)
    );
    assert!(
        json_arr(&alice_dossier_got["links"], "incoming")?
            .iter()
            .any(|l| l["id"] == alice_priv_link_id)
    );

    let bob_dossier_got = env
        .tool_ok(bob_jwt, "get_record", json!({ "id": dossier_id }))
        .await?;
    let bob_dossier_dump = bob_dossier_got.to_string();
    assert!(!bob_dossier_dump.contains(&alice_priv_link_id));
    assert!(!bob_dossier_dump.contains("PRIVATE-ALICE-NOTE"));

    verify_private_link_audit_visibility(
        &env.ephemeral_admin_pool,
        env.bob_id,
        env.alice_id,
        alice_priv_link_uuid,
    )
    .await?;

    // 12.4 Read-only enforcement, validation, and unlink
    env.tool_err(
        bob_jwt,
        "manage_record_links",
        json!({
            "action": "link",
            "from_id": ro_target_id,
            "to_id": dossier_id,
            "relation": "related_to",
            "reason": "readonly from_id must fail"
        }),
        "WRITE_ACCESS_DENIED",
    )
    .await?;

    let bob_to_ro_ok = env
        .tool_ok(
            bob_jwt,
            "manage_record_links",
            json!({
                "action": "link",
                "from_id": bob_priv_link_id,
                "to_id": ro_target_id,
                "relation": "related_to",
                "note": "Reference link from writable doc",
                "reason": "link writable doc to read-only target"
            }),
        )
        .await?;
    assert_eq!(bob_to_ro_ok["changed"], true);

    env.tool_err(
        bob_jwt,
        "manage_record_links",
        json!({
            "action": "link",
            "from_id": bob_priv_link_id,
            "to_id": alice_priv_link_id,
            "relation": "related_to",
            "reason": "inaccessible to_id must fail"
        }),
        "NOT_FOUND",
    )
    .await?;
    env.tool_err(
        alice_jwt,
        "manage_record_links",
        json!({
            "action": "link",
            "from_id": dossier_id,
            "to_id": dossier_id,
            "relation": "related_to",
            "reason": "self-link must fail"
        }),
        "INVALID_INPUT",
    )
    .await?;
    env.tool_err(
        alice_jwt,
        "manage_record_links",
        json!({
            "action": "unlink",
            "from_id": exhibit_id,
            "to_id": dossier_id,
            "relation": "part_of",
            "note": "not allowed on unlink",
            "reason": "note on unlink must fail"
        }),
        "INVALID_INPUT",
    )
    .await?;

    let unlinked_ok = env
        .tool_ok(
            alice_jwt,
            "manage_record_links",
            json!({
                "action": "unlink",
                "from_id": exhibit_id,
                "to_id": dossier_id,
                "relation": "part_of",
                "reason": "remove part_of link"
            }),
        )
        .await?;
    assert_eq!(unlinked_ok["action"], "unlink");
    assert_eq!(unlinked_ok["changed"], true);

    env.tool_err(
        alice_jwt,
        "manage_record_links",
        json!({
            "action": "unlink",
            "from_id": exhibit_id,
            "to_id": dossier_id,
            "relation": "part_of",
            "reason": "second unlink must fail"
        }),
        "NOT_FOUND",
    )
    .await?;

    Ok(())
}

async fn verify_private_link_audit_visibility(
    pool: &PgPool,
    bob_id: UserId,
    alice_id: UserId,
    alice_priv_link_uuid: Uuid,
) -> Result<()> {
    let query = "SELECT COUNT(*)::bigint FROM context.audit_log
         WHERE table_name = 'context.record_links'
           AND (record_id = $1
                OR (new_data->>'to_id')::uuid = $1
                OR (old_data->>'to_id')::uuid = $1)";
    for (uid, expected, msg) in [
        (
            bob_id,
            0i64,
            "Bob must see 0 audit_log rows for links touching Alice's private document",
        ),
        (
            alice_id,
            2i64,
            "Alice must see both audit_log rows for her private document links",
        ),
    ] {
        let mut tx = begin_role_tx(pool, "myctx_user", uid).await?;
        let cnt: i64 = sqlx::query_scalar(query)
            .bind(alice_priv_link_uuid)
            .fetch_one(&mut *tx)
            .await?;
        assert_eq!(cnt, expected, "{msg}");
        tx.rollback().await?;
    }
    Ok(())
}
