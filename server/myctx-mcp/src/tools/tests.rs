use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use myctx_blobs::BlobStore;
use myctx_caller::{AuthUser, Caller, ErrorCode, ServiceError};
use myctx_connector_host::ConnectedAccountSyncEngine;
use myctx_connector_host::options::SyncOptions;
use myctx_records::signals::Signals;
use myctx_sealing::Keys;
use myctx_transactions::db::DbPools;
use myctx_transfers::FileStore;
use myctx_transfers::options::FileOptions;
use myctx_types::{AuthScope, DbRole, EffectiveScopes, RecordKind, UserId};
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

use super::*;
use crate::options::test_options;
use crate::schema::access::approvals::CreateApprovalLinkInput;
use crate::schema::access::sharing::{
    ManageCircleAction, ManageCircleInput, ManageRecordAccessAction, ManageRecordAccessInput,
};
use crate::schema::records::links::{ManageRecordLinksAction, ManageRecordLinksInput};
use crate::schema::records::manage::{ManageRecordAction, ManageRecordInput};
use crate::schema::records::read::GetRecordInput;
use crate::schema::records::save::SaveRecordInput;
use crate::schema::search::{OrientInput, SearchInput};
use crate::schema::transfers::{CreateUploadLinkInput, UploadFileInput};

fn test_file_options() -> FileOptions {
    FileOptions {
        max_blob_bytes: 1_048_576,
        max_direct_upload_bytes: 524_288,
        download_ttl: Duration::from_mins(5),
        upload_ttl: Duration::from_mins(10),
        max_capabilities: 100,
        max_concurrent_transfers: 1,
        upload_cutoff_bytes: 262_144,
        max_proxied_chunks_per_part: 64,
        multipart_session_ttl: Duration::from_hours(24),
        max_open_uploads_per_user: 8,
        multipart_strict_mime_allowlist: false,
    }
}

pub fn deps_with(pools: &DbPools, blobs: Arc<dyn BlobStore>) -> ToolDeps {
    let signals = Signals::default();
    ToolDeps {
        options: Arc::new(test_options()),
        access: Access::new(pools.clone()),
        records: Records::new(pools.clone(), Keys::default(), signals.clone()),
        changes: Changes::new(pools.clone(), Keys::default(), signals.clone(), 3),
        search: Search::new(Arc::default(), pools.clone(), Keys::default()),
        connections: Connections::new(
            pools.clone(),
            Keys::default(),
            myctx_connector_host::Connectors::new([]),
        ),
        transfers: Arc::new(FileTransfers::new(
            Arc::new(test_file_options()),
            pools.clone(),
            Keys::default(),
            signals,
            FileStore::new(blobs),
        )),
        connected_accounts: None,
    }
}

pub fn with_accounts(deps: ToolDeps, pools: DbPools) -> ToolDeps {
    let sync = Arc::new(ConnectedAccountSyncEngine::new(
        SyncOptions {
            poll_tick: Duration::from_secs(11),
            max_message_bytes: 100_000,
            max_blob_bytes: 1_000_000,
            max_connected_accounts_per_user: 2,
            allowed_private_hosts: Vec::new(),
        },
        pools,
        Keys::default(),
        Signals::default(),
        deps.transfers.store().clone(),
        myctx_connector_host::Connectors::new([]),
    ));
    ToolDeps {
        connected_accounts: Some(ConnectedAccountsHandle { sync }),
        ..deps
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
        Duration::from_secs(10),
        Duration::from_secs(30),
    );
    let blobs: Arc<dyn BlobStore> = Arc::new(myctx_blobs::LocalPlaintextBlobStore::open(
        blob_dir.path().to_path_buf(),
    )?);
    Ok((with_accounts(deps_with(&pools, blobs), pools), blob_dir))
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

/// A call with only what each action takes.
fn access(action: ManageRecordAccessAction) -> ManageRecordAccessInput {
    ManageRecordAccessInput {
        action,
        ids: vec![Uuid::now_v7().to_string()],
        member: None,
        circle: None,
        role: None,
        space: None,
        reason: "test".to_string(),
        request_id: None,
    }
}

/// Each action takes only its own inputs, and nothing asks for access without a role.
#[tokio::test]
async fn a_change_of_access_needs_its_inputs() -> anyhow::Result<()> {
    let (deps, _dir) = test_deps()?;
    let auth = auth_with_scopes(&[
        AuthScope::ContextRead,
        AuthScope::ContextWrite,
        AuthScope::SharingWrite,
    ])?;
    let me = auth.db_role.to_string();
    let wrong = [
        json!({ "action": "share", "member": "bob" }),
        json!({ "action": "share", "circle": "family" }),
        json!({ "action": "share", "circle": "family", "role": "owner" }),
        json!({ "action": "share", "role": "read" }),
        json!({ "action": "share", "member": "bob", "circle": "family", "role": "read" }),
        json!({ "action": "set_role", "circle": "family", "role": "owner" }),
        json!({ "action": "set_role", "member": "bob" }),
        json!({ "action": "unshare" }),
        json!({ "action": "unshare", "member": "bob", "role": "read" }),
        json!({ "action": "unshare", "member": me }),
        json!({ "action": "leave", "member": "bob" }),
        json!({ "action": "move" }),
        json!({ "action": "move", "space": "family", "role": "read" }),
        json!({ "action": "leave", "ids": [] }),
    ];
    for mut call in wrong {
        call["reason"] = json!("test");
        if call["ids"].is_null() {
            call["ids"] = json!([Uuid::now_v7()]);
        }
        let err = manage_record_access(&deps, &auth, serde_json::from_value(call.clone())?)
            .await
            .err()
            .with_context(|| call.to_string())?;
        assert_eq!(err.code(), ErrorCode::InvalidInput, "{call}");
    }
    Ok(())
}

#[tokio::test]
async fn tool_handlers_enforce_exact_scope_matrix_before_db_access() -> anyhow::Result<()> {
    let (deps, _dir) = test_deps()?;

    let ctx_read = auth_with_scopes(&[AuthScope::ContextRead])?;
    let ctx_rw = auth_with_scopes(&[AuthScope::ContextRead, AuthScope::ContextWrite])?;
    let vault_read = auth_with_scopes(&[AuthScope::VaultRead])?;
    let nothing = auth_with_scopes(&[])?;

    // 1. get_record requires context:read, orient that or vault:read, and some filters of search too
    let err = orient(&deps, &nothing, OrientInput::default())
        .await
        .err()
        .context("orient must reject a token without a scope for reading")?;
    assert_insufficient_scope(err, &["context:read"])?;

    let err = search(&deps, &nothing, SearchInput::default())
        .await
        .err()
        .context("search must reject a token without a scope for reading")?;
    assert_insufficient_scope(err, &["context:read"])?;

    // Without the right to find documents, an empty list would look like a document without files.
    let document = Some(Uuid::now_v7().to_string());
    for input in [
        SearchInput {
            kind: Some(RecordKind::Document),
            ..SearchInput::default()
        },
        SearchInput {
            document_id: document,
            ..SearchInput::default()
        },
        SearchInput {
            attached: Some(false),
            ..SearchInput::default()
        },
        SearchInput {
            shared_with: Some("bob".into()),
            ..SearchInput::default()
        },
    ] {
        let err = search(&deps, &vault_read, input)
            .await
            .err()
            .context("search must not hide that the right is missing")?;
        assert_insufficient_scope(err, &["context:read"])?;
    }

    // Only a document has an external key.
    let err = get_record(
        &deps,
        &vault_read,
        GetRecordInput {
            space: Some("home".into()),
            external_key: Some("trip".into()),
            ..GetRecordInput::default()
        },
    )
    .await
    .err()
    .context("get_record must reject vault-only token")?;
    assert_insufficient_scope(err, &["context:read"])?;

    // 2. save_record requires context:read + context:write
    let err = save_record(
        &deps,
        &ctx_read,
        SaveRecordInput {
            id: None,
            expected_revision: None,
            space: None,
            prefix: None,
            title: Some("Note".to_string()),
            text: None,
            tags: None,
            search_aliases: None,
            external_key: None,
            starts_on: None,
            ends_on: None,
            clear_fields: None,
            sensitive: None,
            reason: "test".to_string(),
        },
    )
    .await
    .err()
    .context("save_record must reject read-only token")?;
    assert_insufficient_scope(err, &["context:read", "context:write"])?;

    // A result needs a scope for reading too, whichever tool asks for it.
    let result = |action: &str| json!({ "action": action, "circle": "family", "reason": "test", "request_id": Uuid::now_v7() });
    let without = |action: &str, field: &str| {
        let mut call = result(action);
        call.as_object_mut().and_then(|call| call.remove(field));
        call
    };
    let refused = [
        manage_record(
            &deps,
            &nothing,
            serde_json::from_value(without("archive", "circle"))?,
        )
        .await,
        manage_circle(&deps, &nothing, serde_json::from_value(result("archive"))?).await,
        manage_record_access(
            &deps,
            &nothing,
            ManageRecordAccessInput {
                request_id: Some(Uuid::now_v7().to_string()),
                ..access(ManageRecordAccessAction::Leave)
            },
        )
        .await,
        manage_assistant(
            &deps,
            &nothing,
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
            reason: "test".to_string(),
            request_id: None,
        },
    )
    .await
    .err()
    .context("manage_record must reject read-only token")?;
    assert_insufficient_scope(err, &["context:read", "context:write"])?;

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
            joint_ownership: None,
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
                joint_ownership: None,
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

    for (scopes, action) in [
        (&ctx_rw, ManageRecordAccessAction::Share),
        (&ctx_rw, ManageRecordAccessAction::Move),
        (&vault_read, ManageRecordAccessAction::Leave),
    ] {
        let err = manage_record_access(&deps, scopes, access(action))
            .await
            .err()
            .context("manage_record_access must require sharing:write")?;
        assert_insufficient_scope(err, &["context:read", "sharing:write"])?;
    }

    // 5. Files are found with either scope, and stored with the one for files
    let err = get_record(
        &deps,
        &nothing,
        GetRecordInput {
            id: Some(Uuid::now_v7().to_string()),
            ..GetRecordInput::default()
        },
    )
    .await
    .err()
    .context("get_record must reject a token without a scope")?;
    assert_insufficient_scope(err, &["context:read"])?;

    let err = search(&deps, &nothing, SearchInput::default())
        .await
        .err()
        .context("search must reject a token without a scope")?;
    assert_insufficient_scope(err, &["context:read"])?;

    let upload_link = |document_id: Option<String>| CreateUploadLinkInput {
        document_id,
        sensitive: None,
        space: None,
        prefix: None,
        text: None,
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
        text: None,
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
    let err = create_approval_link(&deps, &nothing, ask(1))
        .await
        .err()
        .context("a client only for connected accounts cannot ask for a record")?;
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
