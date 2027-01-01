use anyhow::{Context, Result};
use myctx_database::transfers::multipart::complete::{Unpublished, settle_session};
use myctx_database::transfers::multipart::find_session;
use myctx_test_database::isolated;
use myctx_types::{
    MultipartUploadStatus::{self, AbortRequested, Completing, ObjectCommitted, Published},
    UploadUuid, UserId,
};
use rstest::rstest;
use sqlx::types::Uuid;

use crate::connect;
use crate::multipart_start::reserve;

const RUNS: &str = "1 hour";
const EXPIRED: &str = "-1 hour";

/// The contents of an upload are deleted after `abort_requested`, so one whose version exists must never stay there.
#[rstest]
#[case::published_before_publishing(ObjectCommitted, true, RUNS, Unpublished::Keep, Published)]
#[case::published_and_refused(ObjectCommitted, true, RUNS, Unpublished::RequestAbort, Published)]
#[case::published_and_expired(
    ObjectCommitted,
    true,
    EXPIRED,
    Unpublished::RequestAbortIfExpired,
    Published
)]
#[case::published_and_to_be_deleted(AbortRequested, true, EXPIRED, Unpublished::Keep, Published)]
#[case::ready_to_publish(ObjectCommitted, false, EXPIRED, Unpublished::Keep, ObjectCommitted)]
#[case::refused(
    ObjectCommitted,
    false,
    RUNS,
    Unpublished::RequestAbort,
    AbortRequested
)]
#[case::waits_for_a_retry(
    ObjectCommitted,
    false,
    RUNS,
    Unpublished::RequestAbortIfExpired,
    ObjectCommitted
)]
#[case::expired(
    ObjectCommitted,
    false,
    EXPIRED,
    Unpublished::RequestAbortIfExpired,
    AbortRequested
)]
#[case::to_be_deleted(AbortRequested, false, EXPIRED, Unpublished::Keep, AbortRequested)]
#[case::not_joined_yet(Completing, false, EXPIRED, Unpublished::RequestAbort, Completing)]
#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn an_upload_is_settled(
    #[case] before: MultipartUploadStatus,
    #[case] published: bool,
    #[case] expires_in: &str,
    #[case] unpublished: Unpublished,
    #[case] expected: MultipartUploadStatus,
) -> Result<()> {
    isolated(async |db| {
        let pools = connect(db).await?;
        let user = UserId::from_non_nil(db.create_user("ana").await?)?;
        let id = UploadUuid::now_v7();
        assert!(reserve(&pools, user, id, None, 1).await?);
        sqlx::query(
            "UPDATE mcp.blob_uploads SET status = $1, s3_upload_id = 'in-the-store', next_part_number = 2,
               computed_sha256 = repeat('a', 64), resolved_mime_type = 'application/pdf',
               published_version_id = $2, expires_at = now() + $3::interval,
               updated_at = now() - interval '1 hour'",
        )
        .bind(before.as_str())
        .bind(published.then(Uuid::now_v7))
        .bind(expires_in)
        .execute(&db.admin)
        .await?;
        let session = find_session(&pools, id).await?.context("upload")?;

        let settled = settle_session(&pools, &session, unpublished)
            .await?
            .context("settled")?;
        assert_eq!((settled.before, settled.now), (before, expected));
        let old = session.updated_at;
        let session = find_session(&pools, id).await?.context("upload")?;
        assert_eq!(session.status, expected);
        // One that waits goes to the end of the line too.
        let waits = before == ObjectCommitted && unpublished == Unpublished::RequestAbortIfExpired;
        assert_eq!(session.updated_at > old, expected != before || waits);
        assert_eq!(
            session.upload.encrypted_dek.is_none(),
            expected == MultipartUploadStatus::Published
        );
        Ok(())
    })
    .await
}
