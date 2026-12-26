use std::sync::Arc;

use anyhow::Context as _;
use myctx_blobs::BlobStore;
use myctx_core::config::{Config, DbRole, RuntimeSecrets};
use myctx_core::db::DbPools;
use myctx_core::error::{AppError, ErrorCode};
use myctx_core::types::AuthUser;
use myctx_types::{AuthScope, EffectiveScopes, UserId};
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

use super::*;
use crate::schema::documents::{
    GetDocumentInput, ManageDocumentAction, ManageDocumentInput, OrientInput,
    SaveDocumentCircleLink, SaveDocumentInput, SearchDocumentsInput,
};
use crate::schema::files::{CreateUploadLinkInput, GetFileInput, UploadFileInput};
use crate::schema::secrets::GetSecretInput;
use crate::schema::sharing::{
    AclRole, ManageCircleAction, ManageCircleInput, ManageDocumentAccessAction,
    ManageDocumentAccessInput, ManageDocumentLinksAction, ManageDocumentLinksInput,
};

fn test_deps(allow_secrets: bool) -> anyhow::Result<(ToolDeps, tempfile::TempDir)> {
    let blob_dir = tempfile::Builder::new()
        .prefix("lc-mcp-tools-test-")
        .tempdir()?;
    let toml = format!(
        r#"
[server]
public_base_url = "https://ctx.example.com"
allow_secrets = {allow_secrets}

[auth.provider]
id = "rauthy"
display_name = "Rauthy"
issuer = "https://id.ts.example.com/auth/v1"
client_id = "myctx-console"

[auth.external_as]
provider = "rauthy"
scopes_supported = ["context:read", "context:write", "sharing:write", "vault:read", "vault:write", "sources:read", "sources:write"]
required_scopes = ["context:read"]

[files]
blob_dir = "{}"
"#,
        blob_dir.path().display()
    );
    let secrets =
        RuntimeSecrets::empty_for_db_url("postgres://myctx_mcp:pw@127.0.0.1:5432/context");
    let config = Arc::new(Config::from_toml_and_secrets(&toml, secrets)?);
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
    Ok((
        ToolDeps {
            config,
            pools,
            blobs,
            registry: None,
            sources: None,
        },
        blob_dir,
    ))
}

fn auth_with_scopes(scopes: &[AuthScope]) -> anyhow::Result<AuthUser> {
    Ok(AuthUser {
        user_id: UserId::from_non_nil(Uuid::now_v7())?,
        subject: myctx_types::OidcSubject::try_new("sub-alice")?,
        issuer: myctx_types::StoredOidcIssuer::try_new("https://id.ts.example.com/auth/v1")?,
        db_role: DbRole::parse("alice")?,
        client_id: "claude-client".to_string(),
        secret_client: None,
        actor: "claude-mcp".to_string(),
        scopes: EffectiveScopes::from_scopes(scopes.iter().copied())?,
        credential_id: Some("jti-123".to_string()),
    })
}

fn assert_insufficient_scope(err: AppError, expected: &[&str]) -> anyhow::Result<()> {
    let payload = err.mcp_error_payload();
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
    let (deps_secrets, _dir1) = test_deps(true)?;
    let (deps_no_secrets, _dir2) = test_deps(false)?;

    let ctx_read = auth_with_scopes(&[AuthScope::ContextRead])?;
    let ctx_rw = auth_with_scopes(&[AuthScope::ContextRead, AuthScope::ContextWrite])?;
    let vault_read = auth_with_scopes(&[AuthScope::VaultRead])?;

    // 1. orient / search_documents / get_document require context:read
    let err = orient(
        &deps_secrets,
        &vault_read,
        OrientInput {
            space: None,
            recent_limit: None,
            catalog_limit: None,
            expiring_days: None,
        },
    )
    .await
    .err()
    .context("orient must reject vault-only token")?;
    assert_insufficient_scope(err, &["context:read"])?;

    let err = search_documents(
        &deps_secrets,
        &vault_read,
        SearchDocumentsInput {
            query: None,
            space: None,
            tags: None,
            expiring_within_days: None,
            include_overdue: None,
            include_archived: None,
            limit: None,
        },
    )
    .await
    .err()
    .context("search_documents must reject vault-only token")?;
    assert_insufficient_scope(err, &["context:read"])?;

    let err = get_document(
        &deps_secrets,
        &vault_read,
        GetDocumentInput {
            id: Some(Uuid::now_v7().to_string()),
            space: None,
            external_key: None,
            include_archived: None,
            version: None,
            body_offset: None,
            max_body_chars: None,
        },
    )
    .await
    .err()
    .context("get_document must reject vault-only token")?;
    assert_insufficient_scope(err, &["context:read"])?;

    // 2. save_document requires context:read + context:write (+ sharing:write for co_owners)
    let err = save_document(
        &deps_secrets,
        &ctx_read,
        SaveDocumentInput {
            id: None,
            expected_version: None,
            space: None,
            title: Some("Note".to_string()),
            body: None,
            tags: None,
            search_aliases: None,
            external_key: None,
            starts_on: None,
            ends_on: None,
            clear_fields: None,
            circles: None,
            co_owners: None,
            reason: "test".to_string(),
        },
    )
    .await
    .err()
    .context("save_document must reject read-only token")?;
    assert_insufficient_scope(err, &["context:read", "context:write"])?;

    let err = save_document(
        &deps_secrets,
        &ctx_rw,
        SaveDocumentInput {
            id: None,
            expected_version: None,
            space: None,
            title: Some("Shared Note".to_string()),
            body: None,
            tags: None,
            search_aliases: None,
            external_key: None,
            starts_on: None,
            ends_on: None,
            clear_fields: None,
            circles: None,
            co_owners: Some(vec!["bob".to_string()]),
            reason: "test".to_string(),
        },
    )
    .await
    .err()
    .context("save_document with co_owners must require sharing:write")?;
    assert_insufficient_scope(err, &["context:read", "context:write", "sharing:write"])?;

    // 3. manage_document & manage_document_links
    let err = manage_document(
        &deps_secrets,
        &ctx_read,
        ManageDocumentInput {
            action: ManageDocumentAction::Archive,
            id: Some(Uuid::now_v7().to_string()),
            expected_version: Some(1),
            file_id: None,
            ids: None,
            target_space: None,
            confirm_share_secret: None,
            reason: "test".to_string(),
        },
    )
    .await
    .err()
    .context("manage_document must reject read-only token")?;
    assert_insufficient_scope(err, &["context:read", "context:write"])?;

    let err = manage_document(
        &deps_secrets,
        &ctx_rw,
        ManageDocumentInput {
            action: ManageDocumentAction::Archive,
            id: None,
            expected_version: None,
            file_id: Some(Uuid::now_v7().to_string()),
            ids: None,
            target_space: None,
            confirm_share_secret: None,
            reason: "test".to_string(),
        },
    )
    .await
    .err()
    .context("manage_document file archive must require vault:write")?;
    assert_insufficient_scope(
        err,
        &["context:read", "context:write", "vault:read", "vault:write"],
    )?;

    let err = manage_document(
        &deps_secrets,
        &ctx_rw,
        ManageDocumentInput {
            action: ManageDocumentAction::MoveSpace,
            id: Some(Uuid::now_v7().to_string()),
            expected_version: Some(1),
            file_id: None,
            ids: None,
            target_space: Some("family".to_string()),
            confirm_share_secret: None,
            reason: "test".to_string(),
        },
    )
    .await
    .err()
    .context("manage_document move_space must require sharing:write")?;
    assert_insufficient_scope(err, &["context:read", "context:write", "sharing:write"])?;

    let err = manage_document_links(
        &deps_secrets,
        &ctx_read,
        ManageDocumentLinksInput {
            action: ManageDocumentLinksAction::Link,
            from_id: Uuid::now_v7().to_string(),
            to_id: Uuid::now_v7().to_string(),
            relation: "related_to".to_string(),
            note: None,
            reason: "test".to_string(),
        },
    )
    .await
    .err()
    .context("manage_document_links must reject read-only token")?;
    assert_insufficient_scope(err, &["context:read", "context:write"])?;

    // 4. manage_circle per-action scopes & manage_document_access
    let err = manage_circle(
        &deps_secrets,
        &vault_read,
        ManageCircleInput {
            action: ManageCircleAction::List,
            include_archived: None,
            circle: None,
            description: None,
            auto_co_own: None,
            member: None,
            role: None,
            confirm_share_secret: None,
            reason: None,
        },
    )
    .await
    .err()
    .context("manage_circle list must require context:read")?;
    assert_insufficient_scope(err, &["context:read"])?;

    let err = manage_circle(
        &deps_secrets,
        &ctx_read,
        ManageCircleInput {
            action: ManageCircleAction::Create,
            include_archived: None,
            circle: Some("family".to_string()),
            description: None,
            auto_co_own: None,
            member: None,
            role: None,
            confirm_share_secret: None,
            reason: Some("test".to_string()),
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
        ManageCircleAction::Invite,
    ] {
        let err = manage_circle(
            &deps_secrets,
            &ctx_rw,
            ManageCircleInput {
                action,
                include_archived: None,
                circle: Some("family".to_string()),
                description: None,
                auto_co_own: None,
                member: None,
                role: None,
                confirm_share_secret: None,
                reason: Some("test".to_string()),
            },
        )
        .await
        .err()
        .with_context(|| format!("{} must require sharing:write", action.as_str()))?;
        assert_insufficient_scope(err, &["context:read", "sharing:write"])?;
    }

    let err = manage_document_access(
        &deps_secrets,
        &ctx_rw,
        ManageDocumentAccessInput {
            action: ManageDocumentAccessAction::AddMember,
            id: Uuid::now_v7().to_string(),
            member: Some("bob".to_string()),
            role: Some(AclRole::Read),
            circle: None,
            access: None,
            confirm_share_secret: None,
            reason: "test".to_string(),
        },
    )
    .await
    .err()
    .context("manage_document_access must require sharing:write")?;
    assert_insufficient_scope(err, &["context:read", "sharing:write"])?;

    // 5. Vault file & secret scopes
    let err = get_file(
        &deps_secrets,
        &ctx_rw,
        GetFileInput {
            file_id: Uuid::now_v7().to_string(),
            inline_image: None,
        },
    )
    .await
    .err()
    .context("get_file must require vault:read")?;
    assert_insufficient_scope(err, &["vault:read"])?;

    let err = create_upload_link(
        &deps_secrets,
        &vault_read,
        CreateUploadLinkInput {
            document_id: Uuid::now_v7().to_string(),
            description: None,
            replace_file_id: None,
            reason: None,
        },
    )
    .await
    .err()
    .context("create_upload_link must require vault:write")?;
    assert_insufficient_scope(err, &["vault:read", "vault:write"])?;

    let err = upload_file(
        &deps_secrets,
        &vault_read,
        UploadFileInput {
            document_id: Uuid::now_v7().to_string(),
            filename: "note.txt".to_string(),
            content_text: Some("hi".to_string()),
            content_base64: None,
            mime_type: None,
            description: None,
            replace_file_id: None,
            reason: "test".to_string(),
        },
    )
    .await
    .err()
    .context("upload_file must require vault:write")?;
    assert_insufficient_scope(err, &["vault:read", "vault:write"])?;

    // allow_secrets = false returns VaultAccessDenied (NOT InsufficientScope)
    let err = get_secret(
        &deps_no_secrets,
        &ctx_rw,
        GetSecretInput {
            id: Uuid::now_v7().to_string(),
            key: Some("pin".into()),
            file_id: None,
            request_id: None,
            reason: None,
        },
    )
    .await
    .err()
    .context("get_secret disabled must fail")?;
    assert_eq!(
        err.mcp_error_payload().error.code,
        ErrorCode::VaultAccessDenied
    );

    let err = get_secret(
        &deps_secrets,
        &auth_with_scopes(&[AuthScope::SourcesRead])?,
        GetSecretInput {
            id: Uuid::now_v7().to_string(),
            key: Some("pin".into()),
            file_id: None,
            request_id: None,
            reason: None,
        },
    )
    .await
    .err()
    .context("a source-only client cannot request a record field")?;
    assert_insufficient_scope(err, &["context:read"])?;

    Ok(())
}

#[tokio::test]
async fn circle_tool_inputs_reject_reserved_circle_names_before_db_access() -> anyhow::Result<()> {
    let (deps, _dir) = test_deps(false)?;
    let ctx_rw_share = auth_with_scopes(&[
        AuthScope::ContextRead,
        AuthScope::ContextWrite,
        AuthScope::SharingWrite,
    ])?;

    let err = save_document(
        &deps,
        &ctx_rw_share,
        SaveDocumentInput {
            id: None,
            expected_version: None,
            space: None,
            title: Some("Notes".to_string()),
            body: Some("Body".to_string()),
            tags: None,
            search_aliases: None,
            external_key: None,
            starts_on: None,
            ends_on: None,
            clear_fields: None,
            circles: Some(vec![SaveDocumentCircleLink {
                circle: "postgres".to_string(),
                access: None,
            }]),
            co_owners: None,
            reason: "test reserved circle".to_string(),
        },
    )
    .await
    .err()
    .context("save_document must reject reserved circle name")?;
    assert_eq!(err.mcp_error_payload().error.code, ErrorCode::InvalidInput);

    let err = manage_circle(
        &deps,
        &ctx_rw_share,
        ManageCircleInput {
            action: ManageCircleAction::Create,
            circle: Some("pg_admin".to_string()),
            description: None,
            auto_co_own: None,
            member: None,
            role: None,
            include_archived: None,
            confirm_share_secret: None,
            reason: Some("test reserved circle".to_string()),
        },
    )
    .await
    .err()
    .context("manage_circle must reject reserved circle name")?;
    assert_eq!(err.mcp_error_payload().error.code, ErrorCode::InvalidInput);

    let err = manage_document_access(
        &deps,
        &ctx_rw_share,
        ManageDocumentAccessInput {
            id: Uuid::now_v7().to_string(),
            action: ManageDocumentAccessAction::LinkCircle,
            member: None,
            role: None,
            circle: Some("space_family".to_string()),
            access: None,
            confirm_share_secret: None,
            reason: "test reserved circle".to_string(),
        },
    )
    .await
    .err()
    .context("manage_document_access must reject reserved circle name")?;
    assert_eq!(err.mcp_error_payload().error.code, ErrorCode::InvalidInput);

    Ok(())
}
