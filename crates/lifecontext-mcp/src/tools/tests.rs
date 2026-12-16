use std::sync::Arc;

use anyhow::Context as _;
use lifecontext_blobs::BlobStore;
use lifecontext_core::config::{Config, DbRole, RuntimeSecrets};
use lifecontext_core::db::DbPools;
use lifecontext_core::error::{AppError, McpErrorCode};
use lifecontext_core::types::{AuthUser, CapabilityStore};
use lifecontext_core::validated::{AuthScope, EffectiveScopes, UserId};
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

use super::files::{download_cap_scopes, upload_cap_scopes};
use super::*;
use crate::schema::{
    AclRole, CreateUploadLinkInput, GetFileInput, GetItemInput, GetSecretInput, ManageCircleAction,
    ManageCircleInput, ManageItemAccessAction, ManageItemAccessInput, ManageItemAction,
    ManageItemInput, ManageItemLinksAction, ManageItemLinksInput, OrientInput, SaveItemInput,
    SearchItemsInput, SetSecretInput, UploadFileInput,
};

fn test_deps(allow_secrets: bool) -> anyhow::Result<(ToolDeps, std::path::PathBuf)> {
    let blob_dir = std::env::temp_dir().join(format!("lc-mcp-tools-test-{}", Uuid::now_v7()));
    let toml = format!(
        r#"
[server]
public_base_url = "https://ctx.example.com"
allow_secrets = {allow_secrets}

[auth.provider]
id = "rauthy"
display_name = "Rauthy"
issuer = "https://id.ts.example.com/auth/v1"
client_id = "lifecontext-console"

[auth.external_as]
provider = "rauthy"
scopes_supported = ["context:read", "context:write", "sharing:write", "vault:read", "vault:write", "sources:read", "sources:write"]
required_scopes = ["context:read"]

[files]
blob_dir = "{}"
"#,
        blob_dir.display()
    );
    let secrets =
        RuntimeSecrets::empty_for_db_url("postgres://lifecontext_mcp:pw@127.0.0.1:5432/context");
    let config = Arc::new(Config::from_toml_and_secrets(&toml, secrets)?);
    let main_pool = PgPoolOptions::new()
        .connect_lazy("postgres://lifecontext_mcp:pw@127.0.0.1:5432/context")?;
    let file_pool = PgPoolOptions::new()
        .connect_lazy("postgres://lifecontext_mcp:pw@127.0.0.1:5432/context")?;
    let pools = DbPools::from_pools(main_pool, file_pool, 10_000, 30_000);
    let blobs: Arc<dyn BlobStore> =
        Arc::new(lifecontext_blobs::LocalFsBlobStore::open(blob_dir.clone())?);
    let caps: Arc<dyn CapabilityStore> = Arc::new(
        lifecontext_files::InMemoryCapabilityStore::from_config(&config.files),
    );
    Ok((
        ToolDeps {
            config,
            pools,
            caps,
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
        subject: "sub-alice".to_string(),
        issuer: "https://id.ts.example.com/auth/v1".to_string(),
        db_role: DbRole::parse("alice")?,
        client_id: "claude-client".to_string(),
        actor: "claude-mcp".to_string(),
        scopes: EffectiveScopes::from_scopes(scopes.iter().copied())?,
        credential_id: Some("jti-123".to_string()),
    })
}

fn assert_insufficient_scope(err: AppError, expected: &[&str]) -> anyhow::Result<()> {
    let payload = err.mcp_error_payload();
    assert_eq!(payload.error.code, McpErrorCode::InsufficientScope);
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
    let (deps_secrets, dir1) = test_deps(true)?;
    let (deps_no_secrets, dir2) = test_deps(false)?;

    let ctx_read = auth_with_scopes(&[AuthScope::ContextRead])?;
    let ctx_rw = auth_with_scopes(&[AuthScope::ContextRead, AuthScope::ContextWrite])?;
    let vault_read = auth_with_scopes(&[AuthScope::VaultRead])?;

    // 1. orient / search_items / get_item require context:read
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

    let err = search_items(
        &deps_secrets,
        &vault_read,
        SearchItemsInput {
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
    .context("search_items must reject vault-only token")?;
    assert_insufficient_scope(err, &["context:read"])?;

    let err = get_item(
        &deps_secrets,
        &vault_read,
        GetItemInput {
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
    .context("get_item must reject vault-only token")?;
    assert_insufficient_scope(err, &["context:read"])?;

    // 2. save_item requires context:read + context:write (+ sharing:write for co_owners)
    let err = save_item(
        &deps_secrets,
        &ctx_read,
        SaveItemInput {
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
    .context("save_item must reject read-only token")?;
    assert_insufficient_scope(err, &["context:read", "context:write"])?;

    let err = save_item(
        &deps_secrets,
        &ctx_rw,
        SaveItemInput {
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
    .context("save_item with co_owners must require sharing:write")?;
    assert_insufficient_scope(err, &["context:read", "context:write", "sharing:write"])?;

    // 3. manage_item & manage_item_links
    let err = manage_item(
        &deps_secrets,
        &ctx_read,
        ManageItemInput {
            action: ManageItemAction::Archive,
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
    .context("manage_item must reject read-only token")?;
    assert_insufficient_scope(err, &["context:read", "context:write"])?;

    let err = manage_item(
        &deps_secrets,
        &ctx_rw,
        ManageItemInput {
            action: ManageItemAction::Archive,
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
    .context("manage_item file archive must require vault:write")?;
    assert_insufficient_scope(
        err,
        &["context:read", "context:write", "vault:read", "vault:write"],
    )?;

    let err = manage_item_links(
        &deps_secrets,
        &ctx_read,
        ManageItemLinksInput {
            action: ManageItemLinksAction::Link,
            from_id: Uuid::now_v7().to_string(),
            to_id: Uuid::now_v7().to_string(),
            relation: "related_to".to_string(),
            note: None,
            reason: "test".to_string(),
        },
    )
    .await
    .err()
    .context("manage_item_links must reject read-only token")?;
    assert_insufficient_scope(err, &["context:read", "context:write"])?;

    // 4. manage_circle per-action scopes & manage_item_access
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
            reason: Some("test".to_string()),
        },
    )
    .await
    .err()
    .context("manage_circle create must require context:write")?;
    assert_insufficient_scope(err, &["context:read", "context:write"])?;

    let err = manage_circle(
        &deps_secrets,
        &ctx_rw,
        ManageCircleInput {
            action: ManageCircleAction::Invite,
            include_archived: None,
            circle: Some("family".to_string()),
            description: None,
            auto_co_own: None,
            member: Some("bob".to_string()),
            role: Some(AclRole::Write),
            reason: Some("test".to_string()),
        },
    )
    .await
    .err()
    .context("manage_circle invite must require sharing:write")?;
    assert_insufficient_scope(err, &["context:read", "sharing:write"])?;

    let err = manage_item_access(
        &deps_secrets,
        &ctx_rw,
        ManageItemAccessInput {
            action: ManageItemAccessAction::AddMember,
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
    .context("manage_item_access must require sharing:write")?;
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
            item_id: Uuid::now_v7().to_string(),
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
            item_id: Uuid::now_v7().to_string(),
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
            id: Some(Uuid::now_v7().to_string()),
            space: None,
            external_key: None,
            version: None,
            reason: None,
        },
    )
    .await
    .err()
    .context("get_secret disabled must fail")?;
    assert_eq!(
        err.mcp_error_payload().error.code,
        McpErrorCode::VaultAccessDenied
    );

    let err = get_secret(
        &deps_secrets,
        &ctx_rw,
        GetSecretInput {
            id: Some(Uuid::now_v7().to_string()),
            space: None,
            external_key: None,
            version: None,
            reason: None,
        },
    )
    .await
    .err()
    .context("get_secret by id must require vault:read")?;
    assert_insufficient_scope(err, &["vault:read"])?;

    let err = get_secret(
        &deps_secrets,
        &vault_read,
        GetSecretInput {
            id: None,
            space: Some("alice".to_string()),
            external_key: Some("passport".to_string()),
            version: None,
            reason: None,
        },
    )
    .await
    .err()
    .context("get_secret by external_key must require context:read + vault:read")?;
    assert_insufficient_scope(err, &["context:read", "vault:read"])?;

    let err = set_secret(
        &deps_secrets,
        &vault_read,
        SetSecretInput {
            id: Uuid::now_v7().to_string(),
            secret: serde_json::Map::new(),
            merge: None,
            expected_version: None,
            reason: "test".to_string(),
        },
    )
    .await
    .err()
    .context("set_secret must require vault:write")?;
    assert_insufficient_scope(err, &["vault:read", "vault:write"])?;

    // Capability scope narrowing
    let dl_scopes = download_cap_scopes(&auth_with_scopes(&[
        AuthScope::ContextRead,
        AuthScope::VaultRead,
        AuthScope::VaultWrite,
    ])?);
    assert!(dl_scopes.has(AuthScope::VaultRead));
    assert!(!dl_scopes.has(AuthScope::VaultWrite));
    assert!(!dl_scopes.has(AuthScope::ContextRead));

    let ul_scopes = upload_cap_scopes(&auth_with_scopes(&[
        AuthScope::ContextRead,
        AuthScope::VaultRead,
        AuthScope::VaultWrite,
    ])?);
    assert!(ul_scopes.has(AuthScope::VaultRead));
    assert!(ul_scopes.has(AuthScope::VaultWrite));
    assert!(!ul_scopes.has(AuthScope::ContextRead));

    let _ = std::fs::remove_dir_all(&dir1);
    let _ = std::fs::remove_dir_all(&dir2);
    Ok(())
}
