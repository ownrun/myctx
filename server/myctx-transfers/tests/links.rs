#![expect(clippy::disallowed_methods, reason = "callers of the tests")]

use std::time::Duration;

use anyhow::{Context, Result};
use jiff::Timestamp;
use myctx_caller::{Caller, ServiceError};
use myctx_database::db::DbPools;
use myctx_database::records::files::place::UploadPlace;
use myctx_sealing::Keys;
use myctx_test_database::{isolated, new_data_key};
use myctx_transfers::options::FileOptions;
use myctx_transfers::{FileLinks, MintUploadRequest};
use myctx_types::{
    AuditReason, AuthScope, DbRole, EffectiveScopes, RecordPrefix, RecordText, RecordUuid, UserId,
    VersionUuid,
};
use sqlx::PgPool;

const fn options() -> FileOptions {
    FileOptions {
        max_blob_bytes: 1_048_576,
        max_direct_upload_bytes: 524_288,
        download_ttl: Duration::from_mins(7),
        upload_ttl: Duration::from_mins(20),
        max_capabilities: 100,
        max_concurrent_transfers: 4,
        upload_cutoff_bytes: 262_144,
        max_proxied_chunks_per_part: 64,
        multipart_session_ttl: Duration::from_hours(3),
        max_open_uploads_per_user: 8,
        multipart_strict_mime_allowlist: false,
    }
}

/// The time that a link has left, in whole minutes.
fn minutes_left(expires_at: Timestamp) -> i64 {
    (expires_at.duration_since(Timestamp::now()).as_secs() + 30) / 60
}

async fn replica(url: &str) -> Result<DbPools> {
    let pool = PgPool::connect(url).await?;
    Ok(DbPools::from_pools(
        pool.clone(),
        pool,
        Duration::from_secs(10),
        Duration::from_secs(30),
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
        let options = FileOptions {
            max_capabilities: 1,
            ..options()
        };
        let keys = Keys::default();
        let a = FileLinks::new(&first, &keys, &options);
        let b = FileLinks::new(&second, &keys, &options);
        let scopes = EffectiveScopes::from_scopes([AuthScope::VaultRead])?;
        let for_alice = Caller::new(alice_id, scopes.clone(), "test");
        let for_bob = Caller::new(bob_id, scopes, "test");
        let (alice, bob) = tokio::join!(
            a.mint_download(VersionUuid::now_v7(), DbRole::parse("alice")?, &for_alice,),
            b.mint_download(VersionUuid::now_v7(), DbRole::parse("bob")?, &for_bob,)
        );
        assert!(matches!(
            (alice, bob),
            (Ok(_), Err(ServiceError::LimitReached(_)))
                | (Err(ServiceError::LimitReached(_)), Ok(_))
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
        let options = options();
        let keys = Keys::default();
        let caps = FileLinks::new(&pools, &keys, &options);
        let request = MintUploadRequest {
            place: UploadPlace::New {
                space: None,
                prefix: RecordPrefix::default(),
                sensitive: false,
                attach_to: None,
                details: Default::default(),
            },
            caller: Caller::new(
                alice_id,
                EffectiveScopes::from_scopes([AuthScope::VaultRead, AuthScope::VaultWrite])?,
                "claude-mcp",
            ),
            db_role: DbRole::parse("alice")?,
            description: RecordText::try_new("Scan".into())?,
            reason: AuditReason::try_optional(Some("Upload"))?,
        };
        let mut console = request.clone();
        console.caller = Caller::new(alice_id, EffectiveScopes::console_full(), "console-ui");
        let (_, download_expires) = caps
            .mint_download(
                VersionUuid::now_v7(),
                DbRole::parse("alice")?,
                &request.caller,
            )
            .await?;
        assert_eq!(minutes_left(download_expires), 7);
        let (console_token, upload_expires) = caps.mint_upload(console).await?;
        assert_eq!(minutes_left(upload_expires), 20);
        let stored = caps
            .get_upload(&console_token)
            .await?
            .context("console link")?;
        // Never the console scope. Its page needs context:read to name people.
        assert_eq!(
            stored.caller.scopes().to_strings(),
            ["context:read", "vault:read", "vault:write"]
        );
        assert_eq!(stored.place, request.place);
        // Attaching changes a document too.
        let mut attached = request.clone();
        attached.caller = Caller::new(alice_id, EffectiveScopes::console_full(), "console-ui");
        attached.place = UploadPlace::New {
            space: None,
            prefix: RecordPrefix::default(),
            sensitive: false,
            attach_to: Some(RecordUuid::now_v7()),
            details: Default::default(),
        };
        let (token, _) = caps.mint_upload(attached).await?;
        let stored = caps.get_upload(&token).await?.context("attaching link")?;
        assert_eq!(
            stored.caller.scopes().to_strings(),
            ["context:read", "context:write", "vault:read", "vault:write"]
        );
        assert!(AuditReason::try_optional(Some("bad\nreason")).is_err());
        for (reason, expected) in [(" \t ", "fallback"), ("  scanned  ", "scanned")] {
            let mut trimmed = request.clone();
            trimmed.reason = AuditReason::try_optional(Some(reason))?;
            trimmed.description = RecordText::try_new("One\ntwo".into())?;
            let (token, _) = caps.mint_upload(trimmed).await?;
            let cap = caps.get_upload(&token).await?.context("upload metadata")?;
            assert_eq!(cap.description.as_ref().expose(), "One\ntwo");
            assert_eq!(cap.reason_or("fallback"), expected);
        }
        pools.close().await;
        Ok(())
    })
    .await
}

/// What opens again can still have been saved readable, so this looks at the saved link itself.
#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn a_link_for_a_sensitive_file_keeps_its_description_encrypted() -> Result<()> {
    isolated(async |db| {
        let (_, key, _) = new_data_key()?;
        let pools = replica(&db.prepare().await?).await?;
        let keys = Keys::from(key);
        let alice_id = UserId::from_non_nil(db.create_user("alice").await?)?;
        let options = options();
        let caps = FileLinks::new(&pools, &keys, &options);
        let request = MintUploadRequest {
            place: UploadPlace::New {
                space: None,
                prefix: RecordPrefix::default(),
                sensitive: true,
                attach_to: None,
                details: Default::default(),
            },
            caller: Caller::new(
                alice_id,
                EffectiveScopes::from_scopes([AuthScope::VaultRead, AuthScope::VaultWrite])?,
                "claude-mcp",
            ),
            db_role: DbRole::parse("alice")?,
            description: RecordText::try_new("The door code is DEMO-42".into())?,
            reason: None,
        };
        let (token, _) = caps.mint_upload(request).await?;
        let (description, sealed, all): (String, bool, String) = sqlx::query_as(
            "SELECT payload ->> 'description', payload #>> '{sealed,value}' <> '', payload::text FROM mcp.file_links",
        )
        .fetch_one(&db.admin)
        .await?;
        assert_eq!((description.as_str(), sealed), ("", true));
        assert!(!all.contains("DEMO-42"), "{all}");
        let link = caps.get_upload(&token).await?.context("upload link")?;
        assert_eq!(
            link.description.as_ref().expose(),
            "The door code is DEMO-42"
        );
        pools.close().await;
        Ok(())
    })
    .await
}
