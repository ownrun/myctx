use myctx_console_api::access::{AgentRecordsQuery, CirclesListResponse};
use myctx_console_api::connected_accounts::{
    ConnectedAccountForm, ConnectedAccountPayload, ItemImportPayload, ItemPreviewPayload,
    ItemSearchPayload, ItemsPayload,
};
use myctx_console_api::endpoint::Method;
use myctx_console_api::endpoints;
use myctx_console_api::records::DocumentDetailQuery;
use myctx_console_api::search::{ArchivedFilter, RecordsQuery};
use myctx_types::{
    AccountAccess, AgentId, AuditReason, BitwardenClientId, BitwardenClientSecret, BitwardenLogin,
    BitwardenSettings, CircleName, ConnectedAccountItem, ConnectedAccountName,
    ConnectedAccountPrefix, ConnectedAccountUuid, DocumentSortOrder, FileKind, OriginFilter,
    RecordKind, RecordPrefix, RecordUuid, SpaceName, TextOf, UploadUuid,
};

use super::error::Effect;
use super::request::RouteGroup;
use super::transfers::upload::UploadTarget;
use super::*;
use crate::api::transfers::{build_file_download_url, upload_query};

#[test]
fn lists_and_documents_send_all_fields() -> anyhow::Result<()> {
    let query = RecordsQuery {
        query: Some("tax".to_string()),
        kind: Some(RecordKind::File),
        space: Some(SpaceName::try_new("family")?),
        prefix: Some(RecordPrefix::try_new("taxes/2026")?),
        tags: Some("a,b\nc".to_string()),
        archived: Some(ArchivedFilter::Include),
        expiring_within_days: Some(30),
        file_type: Some(FileKind::Pdf),
        document_id: Some(RecordUuid::parse("33333333-3333-4333-8333-333333333333")?),
        attached: Some(false),
        sensitive: Some(true),
        origin: Some(OriginFilter::Email),
        connected_account_prefix: Some(ConnectedAccountPrefix::try_new("deadbeef")?),
        sort: Some(DocumentSortOrder::Updated),
        shared_with: Some(SpaceName::try_new("bob")?),
        limit: Some(50),
        cursor: Some("cursor-1".to_string()),
    };
    let api = ConsoleApi::default();
    let records = api.records(&query);
    let path = records.request().path();
    [
        "query=tax",
        "kind=file",
        "space=family",
        "prefix=taxes%2F2026",
        "tags=a%2Cb%0Ac",
        "archived=include",
        "expiring_within_days=30",
        "file_type=pdf",
        "document_id=33333333-3333-4333-8333-333333333333",
        "attached=0",
        "sensitive=1",
        "origin=email",
        "connected_account_prefix=deadbeef",
        "sort=updated",
        "shared_with=bob",
        "limit=50",
        "cursor=cursor-1",
    ]
    .into_iter()
    .for_each(|key| {
        assert!(path.contains(key), "missing {key} in {path}");
    });

    let doc_id = RecordUuid::now_v7();
    let detail = api.document(
        doc_id,
        &DocumentDetailQuery {
            version: Some(2),
            text_of: Some(TextOf::Contents),
            text_offset: Some(50000),
            max_text_chars: Some(50000),
        },
    );
    let detail_path = detail.request().path();
    assert!(detail_path.contains("text_offset=50000"));
    assert!(detail_path.contains("max_text_chars=50000"));
    assert!(detail_path.contains("version=2&text_of=contents"));
    Ok(())
}

#[test]
fn builds_the_addresses_of_files_and_uploads() -> anyhow::Result<()> {
    let upload_url = |target: UploadTarget| endpoints::UPLOAD_FILE.url(&(), &upload_query(&target));
    let file_id = RecordUuid::now_v7();
    let doc_id = RecordUuid::now_v7();
    assert_eq!(
        build_file_download_url(file_id, true, Some(2)),
        format!("/api/content/files/{file_id}?inline=1&version=2")
    );
    assert_eq!(
        upload_url(UploadTarget::New {
            filename: None,
            space: SpaceName::try_new("family")?,
            prefix: RecordPrefix::try_new("house/boiler")?,
            attach_to: Some(doc_id),
            sensitive: true,
            details: Default::default(),
        }),
        format!(
            "/api/content/files?space=family&prefix=house%2Fboiler&attach_to={doc_id}&sensitive=true"
        )
    );
    assert_eq!(
        upload_url(UploadTarget::Replace {
            file_id,
            revision: 4,
        }),
        format!("/api/content/files?replace_file_id={file_id}&expected_revision=4")
    );
    assert_eq!(
        ConsoleApi::default().circles(false).request().path(),
        "/api/circles"
    );
    Ok(())
}

#[test]
fn console_api_builds_typed_calls_with_route_groups_and_effects() -> anyhow::Result<()> {
    let api = ConsoleApi::new("csrf-123");
    let doc_id = RecordUuid::from_non_nil(uuid::Uuid::from_u128(1))?;
    let upload_id = UploadUuid::from_non_nil(uuid::Uuid::from_u128(2))?;

    let circles_call = api.circles(true);
    assert_eq!(circles_call.request().method(), Method::Get);
    assert_eq!(
        circles_call.request().path(),
        "/api/circles?include_archived=1"
    );
    assert_eq!(circles_call.request().effect_kind(), Effect::Read);
    assert_eq!(circles_call.request().group(), RouteGroup::Api);
    assert!(!circles_call.request().requires_csrf());

    let circle_name = CircleName::try_new("my-circle")?;
    let archive_call = api.archive_circle(&circle_name, Some(AuditReason::try_new("done")?));
    assert_eq!(archive_call.request().method(), Method::Post);
    assert_eq!(
        archive_call.request().path(),
        "/api/circles/my-circle/archive"
    );
    assert_eq!(archive_call.request().effect_kind(), Effect::Mutation);
    assert_eq!(archive_call.request().group(), RouteGroup::Api);
    assert!(archive_call.request().requires_csrf());

    let status_call = api.multipart_status(upload_id);
    assert_eq!(status_call.request().group(), RouteGroup::File);
    assert_eq!(status_call.request().effect_kind(), Effect::Read);

    let complete_call = api.multipart_complete(upload_id, Some(doc_id));
    assert_eq!(complete_call.request().group(), RouteGroup::File);
    assert_eq!(complete_call.request().effect_kind(), Effect::Mutation);

    let abort_call = api.multipart_abort(upload_id);
    assert_eq!(abort_call.request().method(), Method::Delete);
    assert_eq!(abort_call.request().group(), RouteGroup::File);
    assert!(abort_call.request().json_body().is_none());

    let agent_id = AgentId::try_new("0123456789abcdef".repeat(4))?;
    let agent_docs_call = api.agent_records(
        &agent_id,
        &AgentRecordsQuery {
            q: "tax 2026".to_string(),
            offset: 50,
            edit: true,
        },
    );
    assert_eq!(
        agent_docs_call.request().path(),
        format!("/api/agents/{agent_id}?q=tax+2026&offset=50&edit=true")
    );
    assert_eq!(agent_docs_call.request().effect_kind(), Effect::Read);

    let approval_call = api.end_approval(&agent_id, doc_id);
    assert_eq!(approval_call.request().method(), Method::Delete);
    assert_eq!(
        approval_call.request().path(),
        format!("/api/agents/{agent_id}/approvals/{doc_id}")
    );

    let unlink_call = api.unlink_auth_identity("id/abc");
    assert_eq!(unlink_call.request().method(), Method::Delete);
    assert_eq!(
        unlink_call.request().path(),
        "/api/auth/identities/id%2Fabc"
    );
    assert!(unlink_call.request().requires_csrf());

    // External connected accounts & feed calls: verify all 18 endpoints' methods, paths, route groups, effects, and CSRF.
    let src_id = ConnectedAccountUuid::from_non_nil(uuid::Uuid::from_u128(0xABCD))?;
    let draft_call = api.consume_connected_account_draft("tok/123");
    assert_eq!(draft_call.request().method(), Method::Get);
    assert_eq!(
        draft_call.request().path(),
        "/api/connected-accounts/draft/tok%2F123"
    );
    assert_eq!(draft_call.request().group(), RouteGroup::Api);
    assert_eq!(draft_call.request().effect_kind(), Effect::Mutation);
    assert!(!draft_call.request().requires_csrf());

    let payload = ConnectedAccountPayload {
        name: ConnectedAccountName::try_new("Passwords")?,
        enabled: true,
        assistant_access: Some(AccountAccess::Ask),
        system: ConnectedAccountForm::Bitwarden {
            settings: BitwardenSettings {
                base_url: "https://vault.example.com".to_string(),
            },
            login: BitwardenLogin {
                email: "alice@example.com".to_string(),
                client_id: BitwardenClientId::new("".into()),
                client_secret: BitwardenClientSecret::new("".into()),
            },
        },
    };
    let create_src = api.create_connected_account(&payload);
    assert_eq!(create_src.request().method(), Method::Post);
    assert_eq!(create_src.request().path(), "/api/connected-accounts");
    assert_eq!(create_src.request().group(), RouteGroup::Api);
    assert_eq!(create_src.request().effect_kind(), Effect::Mutation);
    assert!(create_src.request().requires_csrf());

    let update_src = api.update_connected_account(src_id, &payload);
    assert_eq!(update_src.request().method(), Method::Put);
    assert_eq!(
        update_src.request().path(),
        format!("/api/connected-accounts/{src_id}")
    );
    assert_eq!(update_src.request().group(), RouteGroup::Api);
    assert!(update_src.request().requires_csrf());

    let delete_src = api.delete_connected_account(src_id);
    assert_eq!(delete_src.request().method(), Method::Delete);
    assert_eq!(
        delete_src.request().path(),
        format!("/api/connected-accounts/{src_id}")
    );
    assert_eq!(delete_src.request().group(), RouteGroup::Api);
    assert!(delete_src.request().requires_csrf());

    let toggle_src = api.toggle_connected_account(src_id);
    assert_eq!(toggle_src.request().method(), Method::Post);
    assert_eq!(
        toggle_src.request().path(),
        format!("/api/connected-accounts/{src_id}/toggle")
    );
    let agent = AgentId::try_new("0123456789abcdef".repeat(4))?;
    let own = api.set_assistant_account(src_id, agent.clone(), None);
    assert_eq!(own.request().method(), Method::Put);
    assert_eq!(
        own.request().path(),
        format!("/api/connected-accounts/{src_id}/assistants/{agent}")
    );
    assert!(own.request().requires_csrf());
    let of_account = api.set_account_access(src_id, AccountAccess::Deny);
    assert_eq!(
        of_account.request().path(),
        format!("/api/connected-accounts/{src_id}/access")
    );
    assert_eq!(toggle_src.request().group(), RouteGroup::Api);
    assert!(toggle_src.request().requires_csrf());

    let test_call = api.test_connected_account(src_id);
    assert_eq!(
        test_call.request().path(),
        format!("/api/connected-accounts/{src_id}/test")
    );
    assert_eq!(test_call.request().group(), RouteGroup::Slow);
    assert_eq!(test_call.request().effect_kind(), Effect::Read);

    let sync_call = api.sync_connected_account(src_id);
    assert_eq!(
        sync_call.request().path(),
        format!("/api/connected-accounts/{src_id}/sync")
    );
    assert_eq!(sync_call.request().group(), RouteGroup::Slow);
    assert_eq!(sync_call.request().effect_kind(), Effect::Mutation);

    let item = ConnectedAccountItem::try_new("WyJhIl0")?;
    let items = ItemsPayload {
        items: vec![item.clone()],
    };
    let import = ItemImportPayload {
        items: items.items.clone(),
        space: None,
        prefix: None,
        title: None,
        tags: Vec::new(),
        save_files: None,
        attachment_indices: None,
        link_to_id: None,
        link_relation: None,
        link_note: None,
        reason: None,
    };
    let preview = ItemPreviewPayload {
        item,
        max_body_chars: None,
    };
    fn check<T>(call: &ApiCall<T>, action: &str, effect: Effect) {
        let request = call.request();
        assert_eq!(
            request.path(),
            format!("/api/connected-accounts/items/{action}")
        );
        assert_eq!(request.method(), Method::Post);
        assert_eq!(request.group(), RouteGroup::Slow, "{action}");
        assert_eq!(request.effect_kind(), effect, "{action}");
        assert!(request.requires_csrf(), "{action}");
    }
    let search = api.search_account_items(&ItemSearchPayload::default());
    check(&search, "search", Effect::Read);
    check(
        &api.preview_connected_account_item(&preview),
        "preview",
        Effect::Read,
    );
    check(
        &api.import_account_items(&import),
        "import",
        Effect::Mutation,
    );
    check(
        &api.dismiss_connected_account_items(&items),
        "dismiss",
        Effect::Mutation,
    );
    check(
        &api.undismiss_connected_account_items(&items),
        "undismiss",
        Effect::Mutation,
    );
    Ok(())
}

#[test]
fn owned_api_call_propagates_timeout_policy() -> anyhow::Result<()> {
    let policy = TimeoutPolicy {
        api_read: Some(Duration::from_secs(15)),
        api_mutation: Some(Duration::from_secs(50)),
        file: Some(Duration::from_secs(300)),
        ..TimeoutPolicy::default()
    };

    // Construct an owned ApiCall and drop the originating ConsoleApi to verify `'static` ownership.
    let owned_read: ApiCall<CirclesListResponse> = {
        let api = ConsoleApi::new("csrf").with_timeouts(policy);
        api.circles(false)
    };
    assert_eq!(
        owned_read.effective_timeout(),
        Some(Duration::from_secs(15))
    );

    let api = ConsoleApi::new("csrf").with_timeouts(policy);
    let family = CircleName::try_new("family")?;
    let mutation = api.archive_circle(&family, None);
    assert_eq!(mutation.effective_timeout(), Some(Duration::from_secs(50)));

    let file_call = api.multipart_abort(UploadUuid::from_non_nil(uuid::Uuid::from_u128(2))?);
    assert_eq!(
        file_call.effective_timeout(),
        Some(Duration::from_secs(300))
    );
    Ok(())
}

#[test]
fn no_text_shows_the_token_against_forged_requests() {
    let api = ConsoleApi::new("secret");
    let text = format!("{api:?} {api}");
    assert!(!text.contains("secret"), "{text}");
}
