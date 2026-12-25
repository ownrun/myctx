use anyhow::{Context, Result};
use myctx_core::config::{DbRole, FilesConfig};
use myctx_core::db::DbPools;
use myctx_core::error::AppError;
use myctx_core::types::{MintUploadRequest, UploadTarget};
use myctx_core::validated::{
    AuthScope, DocumentUuid, EffectiveScopes, FileUuid, ShortDescription, UserId,
};
use myctx_files::FileLinks;
use myctx_postgres_tests::isolated;
use sqlx::PgPool;

async fn replica(url: &str) -> Result<DbPools> {
    let pool = PgPool::connect(url).await?;
    Ok(DbPools::from_pools(
        pool.clone(),
        pool,
        std::time::Duration::from_secs(10),
        std::time::Duration::from_secs(30),
    ))
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn capacity_is_shared_across_replicas() -> Result<()> {
    isolated(async |db| {
        let url = db.prepare().await?;
        let first = replica(&url).await?;
        let second = replica(&url).await?;
        let alice_id = UserId::from_non_nil(db.create_user("alice").await?)?;
        let bob_id = UserId::from_non_nil(db.create_user("bob").await?)?;
        let config = FilesConfig {
            max_capabilities: 1,
            ..FilesConfig::try_default()?
        };
        let a = FileLinks::new(&first, &config);
        let b = FileLinks::new(&second, &config);
        let scopes = EffectiveScopes::from_scopes([AuthScope::VaultRead])?;
        let (alice, bob) = tokio::join!(
            a.mint_download(
                FileUuid::now_v7(),
                alice_id,
                DbRole::parse("alice")?,
                "test".into(),
                scopes.clone(),
                None
            ),
            b.mint_download(
                FileUuid::now_v7(),
                bob_id,
                DbRole::parse("bob")?,
                "test".into(),
                scopes,
                None
            )
        );
        assert!(matches!(
            (alice, bob),
            (Ok(_), Err(AppError::TooManyRequests(_))) | (Err(AppError::TooManyRequests(_)), Ok(_))
        ));
        first.close().await;
        second.close().await;
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn upload_links_validate_metadata_and_limit_scopes() -> Result<()> {
    isolated(async |db| {
        let pools = replica(&db.prepare().await?).await?;
        let alice_id = UserId::from_non_nil(db.create_user("alice").await?)?;
        let config = FilesConfig::try_default()?;
        let caps = FileLinks::new(&pools, &config);
        let request = MintUploadRequest {
            document_id: DocumentUuid::now_v7(),
            document_title: "Passport".to_string(),
            space: "alice".to_string(),
            user_id: alice_id,
            db_role: DbRole::parse("alice")?,
            actor: "claude-mcp".to_string(),
            scopes: EffectiveScopes::from_scopes([AuthScope::VaultRead, AuthScope::VaultWrite])?,
            description: "Scan".to_string(),
            target: UploadTarget::AttachNew,
            reason: "Upload".to_string(),
        };
        for bad in [
            "bad\ntext".to_string(),
            "x".repeat(ShortDescription::MAX_CHARS + 1),
        ] {
            let mut invalid = request.clone();
            invalid.description = bad;
            assert!(matches!(
                caps.mint_upload(invalid).await,
                Err(AppError::Validation(_))
            ));
        }
        let mut console = request.clone();
        console.scopes = EffectiveScopes::console_full();
        let (console_token, _) = caps.mint_upload(console).await?;
        let stored = caps
            .get_upload(&console_token)
            .await?
            .context("console link")?;
        assert_eq!(stored.scopes.to_strings(), ["vault:read", "vault:write"]);
        let mut invalid = request.clone();
        invalid.reason = "bad\nreason".into();
        assert!(matches!(
            caps.mint_upload(invalid).await,
            Err(AppError::Validation(_))
        ));
        for (reason, expected) in [(" \t ", "fallback"), ("  scanned  ", "scanned")] {
            let mut trimmed = request.clone();
            trimmed.reason = reason.into();
            trimmed.description = "  Scan  ".into();
            let (token, _) = caps.mint_upload(trimmed).await?;
            let cap = caps.get_upload(&token).await?.context("upload metadata")?;
            assert_eq!(cap.description.as_str(), "Scan");
            assert_eq!(cap.reason_or("fallback"), expected);
        }
        pools.close().await;
        Ok(())
    })
    .await
}
