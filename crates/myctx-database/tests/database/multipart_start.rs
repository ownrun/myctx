use std::time::Duration;

use anyhow::{Context, Result};
use jiff::{SignedDuration, Timestamp};
use myctx_database::TokenHash;
use myctx_database::db::DbPools;
use myctx_database::records::files::place::UploadPlace;
use myctx_database::records::texts::StoredText;
use myctx_database::transfers::links::{
    FileLinkKind, NewLink, claim_link, issue_link, renew_attempt,
};
use myctx_database::transfers::multipart::find_session;
use myctx_database::transfers::multipart::start::{
    LinkClaim, NewSession, OpenSessionError, open_session, reserve_session,
};
use myctx_test_database::isolated;
use myctx_types::{
    BlobId, GenerationCommitment, GenerationId, MultipartUploadStatus, RecordPrefix, SavedUpload,
    StoreId, StoreName, UploadUuid, UserId, VersionUuid,
};
use rstest::rstest;

use crate::{connect, in_console};

const LINK: [u8; 32] = [7; 32];

/// Reserve an upload of one part. `false` if `max_open` are open already.
pub async fn reserve(
    pools: &DbPools,
    user: UserId,
    id: UploadUuid,
    link: Option<TokenHash>,
    max_open: usize,
) -> Result<bool> {
    let upload = SavedUpload {
        store_id: StoreId::now_v7(),
        blob_id: BlobId::now_v7(),
        s3_key: "uploads/one".into(),
        s3_upload_id: None,
        chunks_per_part: 5,
        gen_id: GenerationId::try_from(1)?,
        gen_commitment: "ab".repeat(32).parse::<GenerationCommitment>()?,
        encrypted_dek: Some(vec![1; 72]),
        total_size_bytes: 1,
        part_size_bytes: 5 * 1024 * 1024,
        total_parts: 1,
        sha256_checkpoint: None,
        computed_sha256: None,
    };
    let place = UploadPlace::New {
        space: None,
        prefix: RecordPrefix::default(),
        sensitive: false,
        attach_to: None,
        details: Default::default(),
    };
    let new = NewSession {
        id,
        file_id: VersionUuid::now_v7(),
        actor: "console-ui",
        place: &place,
        capability_token_hash: link,
        store_name: &"s3".parse::<StoreName>()?,
        upload: &upload,
        filename: "scan.pdf",
        description: &StoredText::Readable(Default::default()),
        declared_mime_type: None,
        reason: "Upload",
        expected_sha256: None,
        expires_at: Timestamp::now() + SignedDuration::from_hours(1),
    };
    Ok(reserve_session(pools, &in_console(user), new, max_open).await?)
}

/// Make a link, begin an attempt with it and reserve an upload for it.
async fn reserve_with_link(pools: &DbPools, user: UserId) -> Result<(UploadUuid, LinkClaim)> {
    let token = TokenHash::from(LINK);
    let link = NewLink {
        token,
        owner: user,
        kind: FileLinkKind::Upload,
        target: None,
        payload: (),
        lifetime: Duration::from_mins(20),
    };
    issue_link(pools, link, 1).await?.context("link")?;
    let attempt = claim_link(pools, token).await?.context("attempt")?;
    let id = UploadUuid::now_v7();
    assert!(reserve(pools, user, id, Some(token), 1).await?);
    let claim = LinkClaim {
        token,
        attempt,
        declaration: [1; 32],
    };
    Ok((id, claim))
}

/// The caller may only cancel the upload in the store if it is not open.
#[rstest]
#[case::in_the_update("CREATE TRIGGER", false)]
#[case::in_the_commit("CREATE CONSTRAINT TRIGGER", true)]
#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn an_error_says_if_the_commit_was_sent(
    #[case] create_trigger: &str,
    #[case] sent: bool,
) -> Result<()> {
    isolated(async |db| {
        let pools = connect(db).await?;
        let user = UserId::from_non_nil(db.create_user("ana").await?)?;
        let id = UploadUuid::now_v7();
        assert!(reserve(&pools, user, id, None, 1).await?);
        let deferred = if sent {
            "DEFERRABLE INITIALLY DEFERRED"
        } else {
            ""
        };
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "CREATE FUNCTION public.refuse() RETURNS trigger LANGUAGE plpgsql AS
               $$ BEGIN RAISE EXCEPTION 'refused'; END $$;
             {create_trigger} refuse AFTER UPDATE ON mcp.blob_uploads {deferred}
               FOR EACH ROW EXECUTE FUNCTION public.refuse();"
        )))
        .execute(&db.admin)
        .await?;

        let Err(err) = open_session(&pools, id, "in-the-store", None).await else {
            anyhow::bail!("the trigger did not refuse");
        };
        assert_eq!(
            matches!(err, OpenSessionError::DuringCommit(_)),
            sent,
            "{err:?}"
        );
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn an_upload_that_does_not_open_leaves_its_link() -> Result<()> {
    isolated(async |db| {
        let pools = connect(db).await?;
        let user = UserId::from_non_nil(db.create_user("ana").await?)?;
        let (id, claim) = reserve_with_link(&pools, user).await?;
        let open = async |link| anyhow::Ok(open_session(&pools, id, "in-the-store", link).await?);

        // Whoever forgets the link does not open the upload.
        assert!(!open(None).await?);
        let session = find_session(&pools, id).await?.context("upload")?;
        assert_eq!(session.status, MultipartUploadStatus::Initializing);

        sqlx::query("UPDATE mcp.blob_uploads SET status = 'aborted', encrypted_dek = NULL")
            .execute(&db.admin)
            .await?;
        assert!(!open(Some(claim)).await?);
        assert!(renew_attempt(&pools, claim.attempt).await?);
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn an_upload_opens_with_its_link() -> Result<()> {
    isolated(async |db| {
        let pools = connect(db).await?;
        let user = UserId::from_non_nil(db.create_user("ana").await?)?;
        let (id, claim) = reserve_with_link(&pools, user).await?;
        assert!(open_session(&pools, id, "in-the-store", Some(claim)).await?);
        assert!(!renew_attempt(&pools, claim.attempt).await?);
        Ok(())
    })
    .await
}

/// Both requests are held until each has counted or waits for the other, so one that does not wait would also find
/// nothing open.
#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn two_requests_cannot_both_take_the_last_place() -> Result<()> {
    isolated(async |db| {
        let pools = connect(db).await?;
        let user = UserId::from_non_nil(db.create_user("ana").await?)?;
        let mut hold = db.admin.begin().await?;
        sqlx::query("LOCK TABLE mcp.blob_uploads IN SHARE MODE")
            .execute(&mut *hold)
            .await?;
        let release = async {
            while sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM pg_stat_activity
                 WHERE datname = current_database() AND cardinality(pg_blocking_pids(pid)) > 0",
            )
            .fetch_one(&db.admin)
            .await?
                < 2
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            hold.commit().await?;
            anyhow::Ok(())
        };
        let reserve = || reserve(&pools, user, UploadUuid::now_v7(), None, 1);
        let (first, second, ()) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::try_join!(reserve(), reserve(), release)
        })
        .await??;
        assert!(first != second, "{first} {second}");
        Ok(())
    })
    .await
}
