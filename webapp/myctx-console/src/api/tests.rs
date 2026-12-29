use myctx_console_api::access::{AgentRecordsQuery, CirclesListResponse};
use myctx_console_api::endpoint::Method;
use myctx_console_api::endpoints;
use myctx_console_api::plugins::{
    EmailFeedPayload, EmailImportPayload, EmailPreviewPayload, EmailThreadImportPayload,
    EmailTriagePayload, PaperlessImportPayload, PaperlessPreviewPayload, PaperlessTriagePayload,
    PluginPayload,
};
use myctx_console_api::records::DocumentDetailQuery;
use myctx_console_api::search::{DocumentsQuery, FilesQuery};
use myctx_types::{
    AgentId, AuditReason, CircleName, DocumentSortOrder, FileKind, ImapFolder, OriginFilter,
    PluginName, PluginPrefix, PluginUuid, RecordKind, RecordPrefix, RecordUuid, SpaceName,
    UploadUuid,
};

use super::error::Effect;
use super::request::RouteGroup;
use super::transfers::upload::UploadTarget;
use super::*;
use crate::api::transfers::{build_file_download_url, upload_query};

#[test]
fn lists_and_documents_send_all_fields() -> anyhow::Result<()> {
    let docs = DocumentsQuery {
        q: Some("tax".to_string()),
        kind: Some(RecordKind::File),
        prefix: Some(RecordPrefix::try_new("taxes/2026")?),
        space: Some(SpaceName::try_new("family")?),
        tag: Some("2026".to_string()),
        tags: Some("a,b".to_string()),
        origin: Some(OriginFilter::Email),
        plugin_prefix: Some(PluginPrefix::try_new("deadbeef")?),
        expiring_days: Some(30),
        include_archived: Some(true),
        sort: Some(DocumentSortOrder::Updated),
        limit: Some(50),
        offset: Some(100),
    };
    let api = ConsoleApi::default();
    let documents = api.documents(&docs);
    let path = documents.request().path();
    [
        "q=tax",
        "kind=file",
        "prefix=taxes%2F2026",
        "space=family",
        "tag=2026",
        "tags=a%2Cb",
        "origin=email",
        "plugin_prefix=deadbeef",
        "expiring_days=30",
        "include_archived=1",
        "sort=updated",
        "limit=50",
        "offset=100",
    ]
    .into_iter()
    .for_each(|key| {
        assert!(path.contains(key), "missing {key} in {path}");
    });

    let files = FilesQuery {
        q: Some("invoice".to_string()),
        kind: Some(FileKind::Pdf),
        space: Some(SpaceName::try_new("home")?),
        prefix: Some(RecordPrefix::try_new("house")?),
        attached: Some(false),
        document: None,
        before: Some("cursor-1".to_string()),
        sensitive: Some(true),
        archived: Some(true),
        limit: Some(25),
    };
    let files = api.files(&files);
    let files_path = files.request().path();
    [
        "q=invoice",
        "kind=pdf",
        "space=home",
        "prefix=house",
        "attached=0",
        "sensitive=1",
        "archived=1",
        "before=cursor-1",
        "limit=25",
    ]
    .into_iter()
    .for_each(|key| {
        assert!(files_path.contains(key), "missing {key} in {files_path}");
    });

    let doc_id = RecordUuid::now_v7();
    let detail = api.document(
        doc_id,
        &DocumentDetailQuery {
            body_offset: Some(50000),
            max_body_chars: Some(50000),
            include_archived: Some(true),
        },
    );
    let detail_path = detail.request().path();
    assert!(detail_path.contains("body_offset=50000"));
    assert!(detail_path.contains("max_body_chars=50000"));
    assert!(detail_path.contains("include_archived=1"));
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

    // External plugins & feed calls: verify all 18 endpoints' methods, paths, route groups, effects, and CSRF.
    let src_id = PluginUuid::from_non_nil(uuid::Uuid::from_u128(0xABCD))?;
    let draft_call = api.consume_plugin_draft("tok/123");
    assert_eq!(draft_call.request().method(), Method::Get);
    assert_eq!(draft_call.request().path(), "/api/plugins/draft/tok%2F123");
    assert_eq!(draft_call.request().group(), RouteGroup::Api);
    assert_eq!(draft_call.request().effect_kind(), Effect::Mutation);
    assert!(!draft_call.request().requires_csrf());

    let payload = PluginPayload::new(PluginName::try_new("Inbox")?);
    let create_src = api.create_plugin(&payload);
    assert_eq!(create_src.request().method(), Method::Post);
    assert_eq!(create_src.request().path(), "/api/plugins");
    assert_eq!(create_src.request().group(), RouteGroup::Api);
    assert_eq!(create_src.request().effect_kind(), Effect::Mutation);
    assert!(create_src.request().requires_csrf());

    let update_src = api.update_plugin(src_id, &payload);
    assert_eq!(update_src.request().method(), Method::Put);
    assert_eq!(
        update_src.request().path(),
        format!("/api/plugins/{src_id}")
    );
    assert_eq!(update_src.request().group(), RouteGroup::Api);
    assert!(update_src.request().requires_csrf());

    let delete_src = api.delete_plugin(src_id);
    assert_eq!(delete_src.request().method(), Method::Delete);
    assert_eq!(
        delete_src.request().path(),
        format!("/api/plugins/{src_id}")
    );
    assert_eq!(delete_src.request().group(), RouteGroup::Api);
    assert!(delete_src.request().requires_csrf());

    let toggle_src = api.toggle_plugin(src_id);
    assert_eq!(toggle_src.request().method(), Method::Post);
    assert_eq!(
        toggle_src.request().path(),
        format!("/api/plugins/{src_id}/toggle")
    );
    assert_eq!(toggle_src.request().group(), RouteGroup::Api);
    assert!(toggle_src.request().requires_csrf());

    let feed_call = api.plugins_feed(&EmailFeedPayload::default());
    assert_eq!(feed_call.request().method(), Method::Post);
    assert_eq!(feed_call.request().path(), "/api/plugins/feed");
    assert_eq!(feed_call.request().group(), RouteGroup::Slow);
    assert_eq!(feed_call.request().effect_kind(), Effect::Read);
    assert!(feed_call.request().requires_csrf());

    let test_call = api.test_plugin(src_id);
    assert_eq!(
        test_call.request().path(),
        format!("/api/plugins/{src_id}/test")
    );
    assert_eq!(test_call.request().group(), RouteGroup::Slow);
    assert_eq!(test_call.request().effect_kind(), Effect::Read);

    let sync_call = api.sync_plugin(src_id);
    assert_eq!(
        sync_call.request().path(),
        format!("/api/plugins/{src_id}/sync")
    );
    assert_eq!(sync_call.request().group(), RouteGroup::Slow);
    assert_eq!(sync_call.request().effect_kind(), Effect::Mutation);

    let email_prev = api.preview_plugin_email(
        src_id,
        &EmailPreviewPayload {
            folder: ImapFolder::try_new("INBOX")?,
            uid: myctx_types::ImapUid::try_new(1)?,
            uidvalidity: myctx_types::ImapUidValidity::try_new(2)?,
            max_body_chars: None,
        },
    );
    assert_eq!(
        email_prev.request().path(),
        format!("/api/plugins/{src_id}/emails/preview")
    );
    assert_eq!(email_prev.request().group(), RouteGroup::Slow);
    assert_eq!(email_prev.request().effect_kind(), Effect::Read);

    let email_imp = api.import_plugin_email(
        src_id,
        &EmailImportPayload {
            folder: ImapFolder::try_new("INBOX")?,
            uid: myctx_types::ImapUid::try_new(1)?,
            uidvalidity: myctx_types::ImapUidValidity::try_new(2)?,
            space: None,
            prefix: None,
            title: None,
            tags: Vec::new(),
            save_attachments: None,
            attachment_indices: None,
            link_to_id: None,
            link_relation: None,
            link_note: None,
            reason: None,
        },
    );
    assert_eq!(
        email_imp.request().path(),
        format!("/api/plugins/{src_id}/emails/import")
    );
    assert_eq!(email_imp.request().group(), RouteGroup::Slow);
    assert_eq!(email_imp.request().effect_kind(), Effect::Mutation);

    let thread_imp = api.import_plugin_email_thread(
        src_id,
        &EmailThreadImportPayload {
            messages: Vec::new(),
            space: None,
            prefix: None,
            title: None,
            tags: Vec::new(),
            save_attachments: None,
            link_to_id: None,
            link_relation: None,
            link_note: None,
            reason: None,
        },
    );
    assert_eq!(
        thread_imp.request().path(),
        format!("/api/plugins/{src_id}/emails/import-thread")
    );
    assert_eq!(thread_imp.request().group(), RouteGroup::Slow);

    let email_dismiss = api.dismiss_plugin_email(
        src_id,
        &EmailTriagePayload {
            external_key: myctx_types::ExternalKey::try_new("email:1")?,
        },
    );
    assert_eq!(
        email_dismiss.request().path(),
        format!("/api/plugins/{src_id}/emails/dismiss")
    );
    assert_eq!(email_dismiss.request().group(), RouteGroup::Api);

    let email_undismiss = api.undismiss_plugin_email(
        src_id,
        &EmailTriagePayload {
            external_key: myctx_types::ExternalKey::try_new("email:1")?,
        },
    );
    assert_eq!(
        email_undismiss.request().path(),
        format!("/api/plugins/{src_id}/emails/undismiss")
    );
    assert_eq!(email_undismiss.request().group(), RouteGroup::Api);

    let pl_doc_id = myctx_types::PaperlessDocId::try_new(7)?;
    let pl_prev = api.preview_paperless(
        src_id,
        &PaperlessPreviewPayload {
            doc_id: pl_doc_id,
            max_body_chars: None,
        },
    );
    assert_eq!(
        pl_prev.request().path(),
        format!("/api/plugins/{src_id}/paperless/preview")
    );
    assert_eq!(pl_prev.request().group(), RouteGroup::Slow);
    assert_eq!(pl_prev.request().effect_kind(), Effect::Read);

    let pl_imp = api.import_paperless(
        src_id,
        &PaperlessImportPayload {
            doc_id: pl_doc_id,
            space: None,
            prefix: None,
            title: None,
            tags: Vec::new(),
            save_pdf: None,
            link_to_id: None,
            link_relation: None,
            link_note: None,
            reason: None,
        },
    );
    assert_eq!(
        pl_imp.request().path(),
        format!("/api/plugins/{src_id}/paperless/import")
    );
    assert_eq!(pl_imp.request().group(), RouteGroup::Slow);

    let pl_dismiss = api.dismiss_paperless(src_id, &PaperlessTriagePayload { doc_id: pl_doc_id });
    assert_eq!(
        pl_dismiss.request().path(),
        format!("/api/plugins/{src_id}/paperless/dismiss")
    );
    assert_eq!(pl_dismiss.request().group(), RouteGroup::Api);
    assert_eq!(pl_dismiss.request().effect_kind(), Effect::Mutation);

    let pl_undismiss =
        api.undismiss_paperless(src_id, &PaperlessTriagePayload { doc_id: pl_doc_id });
    assert_eq!(
        pl_undismiss.request().path(),
        format!("/api/plugins/{src_id}/paperless/undismiss")
    );
    assert_eq!(pl_undismiss.request().group(), RouteGroup::Api);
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
