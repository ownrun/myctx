use anyhow::{Context, Result};
use myctx_config::{DbRole, FilesConfig};
use myctx_core::db::DbPools;
use myctx_core::error::AppError;
use myctx_database_tests::isolated;
use myctx_files::{FileLinks, MintUploadRequest, UploadPlace};
use myctx_types::{
    AuditReason, AuthScope, EffectiveScopes, RecordPrefix, RecordUuid, ShortDescription, UserId,
    VersionUuid,
};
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
                VersionUuid::now_v7(),
                alice_id,
                DbRole::parse("alice")?,
                "test".into(),
                scopes.clone(),
                None
            ),
            b.mint_download(
                VersionUuid::now_v7(),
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
            place: UploadPlace::New {
                space: None,
                prefix: RecordPrefix::default(),
                sensitive: false,
                attach_to: None,
            },
            user_id: alice_id,
            db_role: DbRole::parse("alice")?,
            actor: "claude-mcp".to_string(),
            scopes: EffectiveScopes::from_scopes([AuthScope::VaultRead, AuthScope::VaultWrite])?,
            description: ShortDescription::try_new("Scan")?,
            client: None,
            reason: AuditReason::try_optional(Some("Upload"))?,
        };
        [
            "bad\ntext".to_string(),
            "x".repeat(ShortDescription::MAX_CHARS + 1),
        ]
        .into_iter()
        .for_each(|bad| assert!(ShortDescription::try_new(bad).is_err()));
        let mut console = request.clone();
        console.scopes = EffectiveScopes::console_full();
        let (console_token, _) = caps.mint_upload(console).await?;
        let stored = caps
            .get_upload(&console_token)
            .await?
            .context("console link")?;
        // Never the console scope. Its page needs context:read to name people.
        assert_eq!(
            stored.scopes.to_strings(),
            ["context:read", "vault:read", "vault:write"]
        );
        assert_eq!(stored.place, request.place);
        // Attaching changes a document too.
        let mut attached = request.clone();
        attached.scopes = EffectiveScopes::console_full();
        attached.place = UploadPlace::New {
            space: None,
            prefix: RecordPrefix::default(),
            sensitive: false,
            attach_to: Some(RecordUuid::now_v7()),
        };
        let (token, _) = caps.mint_upload(attached).await?;
        let stored = caps.get_upload(&token).await?.context("attaching link")?;
        assert_eq!(
            stored.scopes.to_strings(),
            ["context:read", "context:write", "vault:read", "vault:write"]
        );
        assert!(AuditReason::try_optional(Some("bad\nreason")).is_err());
        for (reason, expected) in [(" \t ", "fallback"), ("  scanned  ", "scanned")] {
            let mut trimmed = request.clone();
            trimmed.reason = AuditReason::try_optional(Some(reason))?;
            trimmed.description = ShortDescription::try_new("  Scan  ")?;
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
