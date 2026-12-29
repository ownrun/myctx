use std::sync::Arc;

use anyhow::Context as _;
use myctx_blobs::BlobStore;
use myctx_caller::{AuthUser, Caller, ErrorCode, ServiceError};
use myctx_db::db::DbPools;
use myctx_types::{AuthScope, DbRole, EffectiveScopes, UserId};
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

use super::*;
use crate::options::test_options;
use crate::schema::access::approvals::CreateApprovalLinkInput;
use crate::schema::access::sharing::{
    AclRole, ManageCircleAction, ManageCircleInput, ManageRecordAccessAction,
    ManageRecordAccessInput,
};
use crate::schema::records::files::GetFileInput;
use crate::schema::records::links::{ManageRecordLinksAction, ManageRecordLinksInput};
use crate::schema::records::manage::{ManageRecordAction, ManageRecordInput};
use crate::schema::records::read::GetRecordInput;
use crate::schema::records::save::SaveRecordInput;
use crate::schema::search::{OrientInput, SearchFilesInput, SearchRecordsInput};
use crate::schema::transfers::{CreateUploadLinkInput, UploadFileInput};

pub fn deps_with(pools: &DbPools, blobs: Arc<dyn BlobStore>) -> ToolDeps {
    ToolDeps {
        options: Arc::new(test_options()),
        access: Access::new(pools.clone()),
        records: Records::new(pools.clone()),
        requests: Requests::new(pools.clone(), 3),
        search: Search::new(Arc::default(), pools.clone()),
        connections: Connections::new(pools.clone(), myctx_plugins::Plugins::new([])),
        transfers: Arc::new(FileTransfers::new(
            Arc::new(myctx_transfers::test_support::test_options()),
            pools.clone(),
            None,
        )),
        blobs,
        sources: None,
    }
}

fn test_deps() -> anyhow::Result<(ToolDeps, tempfile::TempDir)> {
    let blob_dir = tempfile::Builder::new()
        .prefix("lc-mcp-tools-test-")
        .tempdir()?;
    let main_pool =
        PgPoolOptions::new().connect_lazy("postgres://myctx_mcp:pw@127.0.0.1:5432/context")?;
    let file_pool =
        PgPoolOptions::new().connect_lazy("postgres://myctx_mcp:pw@127.0.0.1:5432/context")?;
    let pools = DbPools::from_pools(
        main_pool,
        file_pool,
        std::time::Duration::from_secs(10),
        std::time::Duration::from_secs(30),
    );
    let blobs: Arc<dyn BlobStore> = Arc::new(myctx_blobs::LocalPlaintextBlobStore::open(
        blob_dir.path().to_path_buf(),
    )?);
    Ok((deps_with(&pools, blobs), blob_dir))
}

#[expect(clippy::disallowed_methods, reason = "a caller of the tests")]
fn auth_with_scopes(scopes: &[AuthScope]) -> anyhow::Result<AuthUser> {
    Ok(AuthUser {
        caller: Caller::new(
            UserId::from_non_nil(Uuid::now_v7())?,
            EffectiveScopes::from_scopes(scopes.iter().copied())?,
            "claude-mcp",
        )
        .with_credential_id(Some("jti-123".to_string())),
        db_role: DbRole::parse("alice")?,
    })
}

fn assert_insufficient_scope(err: ServiceError, expected: &[&str]) -> anyhow::Result<()> {
    let payload = crate::mcp_error_payload(&err);
    assert_eq!(payload.error.code, ErrorCode::InsufficientScope);
    let details = payload
        .error
        .details
        .context("expected required_scopes details")?;
    let got: Vec<&str> = details["required_scopes"]
        .as_array()
        .context("required_scopes array")?
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert_eq!(got, expected);
    Ok(())
}

#[tokio::test]
async fn tool_handlers_enforce_exact_scope_matrix_before_db_access() -> anyhow::Result<()> {
    let (deps, _dir) = test_deps()?;

    let ctx_read = auth_with_scopes(&[AuthScope::ContextRead])?;
    let ctx_rw = auth_with_scopes(&[AuthScope::ContextRead, AuthScope::ContextWrite])?;
    let vault_read = auth_with_scopes(&[AuthScope::VaultRead])?;

    // 1. search_records / get_record require context:read, and orient that or vault:read
    let err = orient(
        &deps,
        &auth_with_scopes(&[AuthScope::SourcesRead])?,
        OrientInput {
            space: None,
            recent_limit: None,
            tag_limit: None,
            expiring_days: None,
        },
    )
    .await
    .err()
    .context("orient must reject a token without a scope for reading")?;
    assert_insufficient_scope(err, &["context:read"])?;

    let err = search_records(
        &deps,
        &vault_read,
        SearchRecordsInput {
            query: None,
            kind: None,
            space: None,
            prefix: None,
            tags: None,
            expiring_within_days: None,
            include_overdue: None,
            include_archived: None,
            shared_with: None,
            limit: None,
            offset: None,
        },
    )
    .await
    .err()
    .context("search_records must reject vault-only token")?;
    assert_insufficient_scope(err, &["context:read"])?;

    let err = get_record(
        &deps,
        &vault_read,
        GetRecordInput {
            id: Some(Uuid::now_v7().to_string()),
            space: None,
            external_key: None,
            version: None,
            include_versions: None,
            body_offset: None,
            max_body_chars: None,
        },
    )
    .await
    .err()
    .context("get_record must reject vault-only token")?;
    assert_insufficient_scope(err, &["context:read"])?;

    // 2. save_record requires context:read + context:write (+ sharing:write for co_owners)
    let err = save_record(
        &deps,
        &ctx_read,
        SaveRecordInput {
            id: None,
            expected_revision: None,
            space: None,
            prefix: None,
            title: Some("Note".to_string()),
            body: None,
            tags: None,
            search_aliases: None,
            external_key: None,
            starts_on: None,
            ends_on: None,
            clear_fields: None,
            sensitive: None,
            circles: None,
            co_owners: None,
            reason: "test".to_string(),
        },
    )
    .await
    .err()
    .context("save_record must reject read-only token")?;
    assert_insufficient_scope(err, &["context:read", "context:write"])?;

    let err = save_record(
        &deps,
        &ctx_rw,
        SaveRecordInput {
            id: None,
            expected_revision: None,
            space: None,
            prefix: None,
            title: Some("Shared Note".to_string()),
            body: None,
            tags: None,
            search_aliases: None,
            external_key: None,
            starts_on: None,
            ends_on: None,
            clear_fields: None,
            sensitive: None,
            circles: None,
            co_owners: Some(vec!["bob".to_string()]),
            reason: "test".to_string(),
        },
    )
    .await
    .err()
    .context("save_record with co_owners must require sharing:write")?;
    assert_insufficient_scope(err, &["context:read", "context:write", "sharing:write"])?;

    // A result needs a scope for reading too, whichever tool asks for it.
    let sources = auth_with_scopes(&[AuthScope::SourcesRead])?;
    let result = |action: &str| json!({ "action": action, "circle": "family", "reason": "test", "request_id": Uuid::now_v7() });
    let without = |action: &str, field: &str| {
        let mut call = result(action);
        call.as_object_mut().and_then(|call| call.remove(field));
        call
    };
    let refused = [
        manage_record(
            &deps,
            &sources,
            serde_json::from_value(without("archive", "circle"))?,
        )
        .await,
        manage_circle(&deps, &sources, serde_json::from_value(result("archive"))?).await,
        manage_record_access(
            &deps,
            &sources,
            serde_json::from_value(without("leave", "circle"))?,
        )
        .await,
        manage_assistant(
            &deps,
            &sources,
            serde_json::from_value(json!({ "reason": "test", "request_id": Uuid::now_v7() }))?,
        )
        .await,
    ];
    refused.into_iter().try_for_each(|refused| {
        let err = refused
            .err()
            .context("a result must require a scope for reading")?;
        assert_insufficient_scope(err, &["context:read"])
    })?;

    // 3. manage_record & manage_record_links
    let err = manage_record(
        &deps,
        &ctx_read,
        ManageRecordInput {
            action: ManageRecordAction::Archive,
            ids: Some(vec![Uuid::now_v7().to_string()]),
            id: None,
            expected_revision: None,
            version: None,
            target_space: None,
            reason: "test".to_string(),
            request_id: None,
        },
    )
    .await
    .err()
    .context("manage_record must reject read-only token")?;
    assert_insufficient_scope(err, &["context:read", "context:write"])?;

    // A token without a scope for documents works with files. To move one it needs `sharing:write` too,
    // and that needs `context:read`.
    for scopes in [
        &[AuthScope::VaultRead][..],
        &[AuthScope::VaultRead, AuthScope::VaultWrite],
    ] {
        let err = manage_record(
            &deps,
            &auth_with_scopes(scopes)?,
            ManageRecordInput {
                action: ManageRecordAction::MoveSpace,
                ids: Some(vec![Uuid::now_v7().to_string()]),
                id: None,
                expected_revision: None,
                version: None,
                target_space: Some("family".to_string()),
                reason: "test".to_string(),
                request_id: None,
            },
        )
        .await
        .err()
        .context("moving a file must require sharing:write")?;
        assert_insufficient_scope(
            err,
            &["context:read", "vault:read", "vault:write", "sharing:write"],
        )?;
    }

    let err = manage_record(
        &deps,
        &ctx_rw,
        ManageRecordInput {
            action: ManageRecordAction::MoveSpace,
            ids: Some(vec![Uuid::now_v7().to_string()]),
            id: None,
            expected_revision: None,
            version: None,
            target_space: Some("family".to_string()),
            reason: "test".to_string(),
            request_id: None,
        },
    )
    .await
    .err()
    .context("manage_record move_space must require sharing:write")?;
    assert_insufficient_scope(err, &["context:read", "context:write", "sharing:write"])?;

    let err = manage_record_links(
        &deps,
        &ctx_read,
        ManageRecordLinksInput {
            action: ManageRecordLinksAction::Link,
            from_id: Uuid::now_v7().to_string(),
            to_id: Uuid::now_v7().to_string(),
            relation: "related_to".to_string(),
            note: None,
            reason: "test".to_string(),
        },
    )
    .await
    .err()
    .context("manage_record_links must reject read-only token")?;
    assert_insufficient_scope(err, &["context:read", "context:write"])?;

    // 4. manage_circle per-action scopes & manage_record_access
    let err = manage_circle(
        &deps,
        &ctx_read,
        ManageCircleInput {
            action: ManageCircleAction::Create,
            circle: "family".to_string(),
            description: None,
            auto_co_own: None,
            member: None,
            role: None,
            reason: "test".to_string(),
            request_id: None,
        },
    )
    .await
    .err()
    .context("manage_circle create must require context:write")?;
    assert_insufficient_scope(err, &["context:read", "context:write"])?;

    for action in [
        ManageCircleAction::Update,
        ManageCircleAction::Archive,
        ManageCircleAction::Restore,
        ManageCircleAction::AddMember,
    ] {
        let err = manage_circle(
            &deps,
            &ctx_rw,
            ManageCircleInput {
                action,
                circle: "family".to_string(),
                description: None,
                auto_co_own: None,
                member: None,
                role: None,
                reason: "test".to_string(),
                request_id: None,
            },
        )
        .await
        .err()
        .with_context(|| format!("{} must require sharing:write", action.as_str()))?;
        assert_insufficient_scope(
            err,
            &[
                "context:read",
                "context:write",
                "vault:read",
                "vault:write",
                "sharing:write",
            ],
        )?;
    }

    let err = manage_record_access(
        &deps,
        &ctx_rw,
        ManageRecordAccessInput {
            action: ManageRecordAccessAction::AddMember,
            id: Some(Uuid::now_v7().to_string()),
            ids: None,
            member: Some("bob".to_string()),
            role: Some(AclRole::Read),
            circle: None,
            access: None,
            reason: "test".to_string(),
            request_id: None,
        },
    )
    .await
    .err()
    .context("manage_record_access must require sharing:write")?;
    assert_insufficient_scope(err, &["context:read", "sharing:write"])?;

    // 5. Files are found with either scope, and stored with the one for files
    let sources_only = auth_with_scopes(&[AuthScope::SourcesRead])?;
    let err = get_file(
        &deps,
        &sources_only,
        GetFileInput {
            id: Uuid::now_v7().to_string(),
            inline_image: None,
            text_offset: None,
            version: None,
        },
    )
    .await
    .err()
    .context("get_file must reject a source-only token")?;
    assert_insufficient_scope(err, &["context:read"])?;

    let search = |document_id: Option<String>, attached| SearchFilesInput {
        query: None,
        kind: None,
        space: None,
        prefix: None,
        document_id,
        attached,
        archived: None,
        cursor: None,
        limit: None,
    };
    let err = search_files(&deps, &sources_only, search(None, None))
        .await
        .err()
        .context("search_files must reject a source-only token")?;
    assert_insufficient_scope(err, &["context:read"])?;
    // Without the right to find documents, an empty list would look like a document without files.
    let files_only = auth_with_scopes(&[AuthScope::VaultRead])?;
    let document = Some(Uuid::now_v7().to_string());
    for input in [search(document, None), search(None, Some(false))] {
        let err = search_files(&deps, &files_only, input)
            .await
            .err()
            .context("search_files must not hide that the right is missing")?;
        assert_insufficient_scope(err, &["context:read"])?;
    }

    let upload_link = |document_id: Option<String>| CreateUploadLinkInput {
        document_id,
        sensitive: None,
        space: None,
        prefix: None,
        description: None,
        title: None,
        tags: None,
        starts_on: None,
        ends_on: None,
        search_aliases: None,
        replace_file_id: None,
        expected_revision: None,
        reason: "test".to_string(),
    };
    let err = create_upload_link(&deps, &vault_read, upload_link(None))
        .await
        .err()
        .context("create_upload_link must require vault:write")?;
    assert_insufficient_scope(err, &["vault:read", "vault:write"])?;

    // Attaching also changes the document.
    let vault_rw = auth_with_scopes(&[AuthScope::VaultRead, AuthScope::VaultWrite])?;
    let err = create_upload_link(
        &deps,
        &vault_rw,
        upload_link(Some(Uuid::now_v7().to_string())),
    )
    .await
    .err()
    .context("attaching must require context:write")?;
    assert_insufficient_scope(
        err,
        &["context:read", "context:write", "vault:read", "vault:write"],
    )?;

    let upload = |replace_file_id: Option<String>, expected_revision| UploadFileInput {
        document_id: None,
        sensitive: None,
        space: None,
        prefix: None,
        filename: "note.txt".to_string(),
        content_text: Some("hi".to_string()),
        content_base64: None,
        mime_type: None,
        description: None,
        title: None,
        tags: None,
        starts_on: None,
        ends_on: None,
        search_aliases: None,
        replace_file_id,
        expected_revision,
        reason: "test".to_string(),
    };
    let err = upload_file(&deps, &vault_read, upload(None, None))
        .await
        .err()
        .context("upload_file must require vault:write")?;
    assert_insufficient_scope(err, &["vault:read", "vault:write"])?;

    let err = upload_file(
        &deps,
        &vault_rw,
        upload(Some(Uuid::now_v7().to_string()), None),
    )
    .await
    .err()
    .context("replacing must require expected_revision")?;
    assert_eq!(err.code(), ErrorCode::InvalidInput);

    // 6. Asking for records
    let ask = |count: usize| CreateApprovalLinkInput {
        read_ids: Some(
            std::iter::repeat_with(|| Uuid::now_v7().to_string())
                .take(count)
                .collect(),
        ),
        edit_ids: None,
        reason: "test".to_string(),
    };
    let err = create_approval_link(&deps, &sources_only, ask(1))
        .await
        .err()
        .context("a source-only client cannot ask for a record")?;
    assert_insufficient_scope(err, &["context:read"])?;
    let err = create_approval_link(&deps, &ctx_read, ask(0))
        .await
        .err()
        .context("asking for nothing must fail")?;
    assert_eq!(err.code(), ErrorCode::InvalidInput);
    let err = create_approval_link(&deps, &ctx_read, ask(21))
        .await
        .err()
        .context("asking for too many must fail")?;
    assert_eq!(err.code(), ErrorCode::InvalidInput);

    Ok(())
}
