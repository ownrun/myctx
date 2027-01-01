use anyhow::{Context as _, Result};
use myctx_caller::{Caller, ErrorCode, ServiceError};
use myctx_database::records::files::place::UploadPlace;
use myctx_test_stores::TestS3Fixture;
use myctx_types::{
    EffectiveScopes, RecordLevel, RecordUuid, TokenHash, UserId, Username, UsernameError,
};
use uuid::Uuid;

use super::*;
use crate::error::{UploadError, UploadErrorCode};
use crate::multipart::types::{is_definite_business_rejection, plan_multipart_upload};
use crate::options::FileOptions;
use crate::test_support::test_options;

#[tokio::test]
async fn an_upload_in_parts_keeps_to_the_limits_of_the_settings() -> Result<()> {
    let options = test_options();
    let s3 = TestS3Fixture::open_new("test-bucket", "my_s3", "prod", 1024, 5, 0).await?;
    let upload_store = MultipartUploadStore::new(Arc::new(s3.store));
    let empty_file = plan_multipart_upload(0, &options, &upload_store);
    assert!(matches!(empty_file, Err(ServiceError::Invalid(_))));
    plan_multipart_upload(options.max_blob_bytes, &options, &upload_store)?;
    let large_file = plan_multipart_upload(options.max_blob_bytes + 1, &options, &upload_store);
    assert!(matches!(large_file, Err(ServiceError::TooLarge(_))));

    let options = FileOptions {
        max_proxied_chunks_per_part: 4,
        ..options
    };
    let large_part = plan_multipart_upload(options.max_blob_bytes, &options, &upload_store);
    assert!(matches!(large_part, Err(ServiceError::TooLarge(_))));
    Ok(())
}

#[tokio::test]
async fn in_process_lock_prevents_concurrent_same_upload_and_releases_cleanly() -> Result<()> {
    let fixture = crate::test_support::local_files()?;
    let svc = &fixture.state.transfers;

    let upload_a = myctx_types::UploadUuid::now_v7();
    let upload_b = myctx_types::UploadUuid::now_v7();
    let g1 = svc
        .try_acquire_in_process_lock(upload_a)
        .context("first lock must succeed")?;
    assert!(
        svc.try_acquire_in_process_lock(upload_a).is_none(),
        "second concurrent lock for same upload_id must fail"
    );
    let g_other = svc
        .try_acquire_in_process_lock(upload_b)
        .context("distinct upload_id must lock independently")?;
    drop(g1);
    assert!(
        svc.try_acquire_in_process_lock(upload_a).is_some(),
        "lock must be re-acquirable after drop"
    );
    drop(g_other);
    Ok(())
}

#[tokio::test]
#[expect(clippy::disallowed_methods, reason = "a caller of the test")]
async fn init_upload_rejects_local_default_store_with_400_coded_error() -> Result<()> {
    let fixture = crate::test_support::local_files()?;
    let svc = &fixture.state.transfers;
    assert!(!svc.is_s3_default_store());
    assert_eq!(
        svc.default_upload_cutoff_bytes(),
        test_options().upload_cutoff_bytes
    );

    let caller = MultipartCaller {
        caller: Caller::new(
            UserId::from_non_nil(Uuid::now_v7())?,
            EffectiveScopes::console_full(),
            "console-ui",
        ),
        username: Username::parse("alice")?,
        capability_token_hash: None,
    };
    let err = svc
        .init_upload(
            &caller,
            MultipartInitInput {
                place: UploadPlace::New {
                    space: None,
                    prefix: myctx_types::RecordPrefix::default(),
                    sensitive: false,
                    attach_to: None,
                    details: Default::default(),
                },
                filename: "video.mp4".to_string(),
                description: "".into(),
                declared_mime_type: None,
                total_size_bytes: 20 * 1_048_576,
                expected_sha256: None,
                reason: String::new(),
            },
        )
        .await
        .err()
        .context("local store must reject multipart init")?;
    assert!(matches!(
        err,
        UploadError::Coded {
            code: UploadErrorCode::MultipartUnsupportedStore,
            ..
        }
    ));

    Ok(())
}

/// The stored contents are deleted after a final answer, so they must wait after every other one.
#[test]
fn stored_contents_are_only_deleted_after_a_final_answer() {
    let text = || "test".to_owned();
    let cause = || anyhow::anyhow!("test");
    let waits = [
        ServiceError::LimitReached(text()),
        ServiceError::ConnectedAccountFailed(text()),
        ServiceError::Unavailable(text()),
        ServiceError::Database("test".into()),
        ServiceError::Io(std::io::Error::other("test")),
        ServiceError::Internal(cause()),
        // The person can give another approval while the contents wait.
        ServiceError::approval_required(&[RecordUuid::now_v7()], RecordLevel::Edit),
        ServiceError::person_required(),
    ];
    let ends = [
        ServiceError::from(UsernameError::InvalidCharacters),
        ServiceError::Invalid(text()),
        ServiceError::NotAllowed(text()),
        ServiceError::NotFound(text()),
        ServiceError::Ended(text()),
        ServiceError::Conflict(text()),
        ServiceError::TooLarge(text()),
        ServiceError::WrongFileType(text()),
        ServiceError::Unusable(text()),
    ];
    let is_final = |err| is_definite_business_rejection(&UploadError::App(err));
    waits.into_iter().for_each(|err| assert!(!is_final(err)));
    ends.into_iter().for_each(|err| assert!(is_final(err)));
    assert!(is_definite_business_rejection(&UploadError::coded(
        UploadErrorCode::UploadAborted,
        "test"
    )));

    let waiting: Vec<_> = ErrorCode::VARIANTS
        .iter()
        .filter(|code| !is_final(ServiceError::tool(**code, "test")))
        .map(|code| code.slug())
        .collect();
    assert_eq!(
        waiting,
        [
            "approval_required",
            "person_required",
            "query_timeout",
            "lock_timeout",
            "unavailable",
            "connected_account_failed",
            "internal_error"
        ]
    );
}

#[test]
fn upload_status_from_str_accepts_all_sql_states_and_rejects_unknown() -> Result<()> {
    use myctx_types::MultipartUploadStatus;

    MultipartUploadStatus::VARIANTS
        .iter()
        .try_for_each(|&expected| {
            let parsed = expected.as_str().parse::<MultipartUploadStatus>()?;
            assert_eq!(parsed, expected);
            anyhow::Ok(())
        })?;
    assert!("cancelled".parse::<MultipartUploadStatus>().is_err());
    assert!("".parse::<MultipartUploadStatus>().is_err());
    Ok(())
}

#[test]
fn an_upload_belongs_to_one_person_and_one_link() -> Result<()> {
    let owner = UserId::from_non_nil(Uuid::now_v7())?;
    let link = TokenHash::from([1; 32]);
    let of = |capability_token_hash| -> Result<MultipartCaller> {
        #[expect(clippy::disallowed_methods, reason = "a caller of the test")]
        let caller = Caller::new(owner, EffectiveScopes::console_full(), "test");
        Ok(MultipartCaller {
            caller,
            username: Username::parse("u_alice")?,
            capability_token_hash,
        })
    };
    let (person, by_link) = (of(None)?, of(Some(link))?);
    let not_found = |answer| matches!(answer, Err(ServiceError::NotFound(_)));

    // Also an upload that a link started, and one that has expired.
    person.check_owns(owner, Some(link), true)?;
    by_link.check_owns(owner, Some(link), false)?;
    assert!(matches!(
        by_link.check_owns(owner, Some(link), true),
        Err(ServiceError::Ended(_))
    ));
    assert!(not_found(by_link.check_owns(
        owner,
        Some(TokenHash::from([2; 32])),
        true
    )));
    assert!(not_found(by_link.check_owns(owner, None, false)));
    let other = UserId::from_non_nil(Uuid::now_v7())?;
    assert!(not_found(person.check_owns(other, None, false)));
    assert!(not_found(by_link.check_owns(other, Some(link), false)));
    Ok(())
}
