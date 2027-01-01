use std::cell::Cell;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result};
use bytes::Bytes;
use futures_util::{StreamExt as _, stream};
use http::StatusCode;
use myctx_age_keys::AgeIdentities;
use myctx_blobs::multipart_uploads::{
    CompletedPart, FinishUploadOutcome, MultipartUploadPlan, MultipartUploadStore,
    ResumeUploadError, RunningHash, S3Error, StorePartError,
};
use myctx_blobs::options::{RecipientPolicy, S3Credentials, S3Limits, S3StoreOptions};
use myctx_blobs::{BlobStore as _, S3EncryptedBlobStore, UploadCleanupError, lcb2_ciphertext_len};
use myctx_test_stores::{
    MockS3Server, TestS3Fixture, test_encryption_options, test_s3_location, test_s3_store_options,
};
use myctx_types::blob::BlobError;
use myctx_types::{BlobRef, GenerationCommitment, GenerationId, SavedUpload, Sha256Hex, StoreId};
use rstest::rstest;
use sha2::{Digest as _, Sha256};
use tokio::io::AsyncReadExt as _;

const PART: usize = 5 * 1024 * 1024;
const MIB: u64 = 1024 * 1024;
const MAX_PART_BYTES: u64 = 64 * MIB;
const RECORD: u64 = MIB + 40;

struct TestUploads {
    mock: MockS3Server,
    store: Arc<S3EncryptedBlobStore>,
    credentials: S3Credentials,
    identities: AgeIdentities,
}

impl TestUploads {
    async fn open() -> Result<Self> {
        let fixture =
            TestS3Fixture::open_new("part-uploads", "my_s3", "prod", 1024 * 1024, 5, PART).await?;
        Ok(Self {
            mock: fixture.mock,
            store: Arc::new(fixture.store),
            credentials: fixture.credentials,
            identities: fixture.identities,
        })
    }

    fn multipart_upload_store(&self) -> MultipartUploadStore {
        MultipartUploadStore::new(Arc::clone(&self.store))
    }

    /// Opens the store again, now only for reading.
    async fn make_read_only(&mut self) -> Result<()> {
        self.reopen(|options| options.encryption.recipient_policy = RecipientPolicy::LegacyReadOnly)
            .await
    }

    async fn reopen(&mut self, change: impl FnOnce(&mut S3StoreOptions)) -> Result<()> {
        let mut options = self.store.options().clone();
        change(&mut options);
        let name = self.store.store_name().clone();
        let store =
            S3EncryptedBlobStore::open(name, options, &self.credentials, &self.identities).await?;
        self.store = Arc::new(store);
        Ok(())
    }

    async fn start(&self, size: usize) -> Result<SavedUpload> {
        let plan = MultipartUploadPlan::compute(size as u64, MAX_PART_BYTES, self.store.options())?;
        let mut saved = self.multipart_upload_store().new_upload(&plan)?;
        saved.s3_upload_id = Some(self.multipart_upload_store().start_upload(&saved).await?);
        Ok(saved)
    }

    /// Stores one part and saves what the next request needs.
    async fn send(&self, saved: &mut SavedUpload, number: u32, contents: &[u8]) -> Result<Sent> {
        let upload = self.multipart_upload_store().resume_upload(saved)?;
        let mut records = 0;
        let head = contents[..contents.len().min(12)].to_vec();
        let rest = chunks(&contents[head.len()..]);
        let stored = upload
            .part(number)?
            .store(head, Some(rest), |_| {
                records += 1;
                async { Ok(()) }
            })
            .await?;
        match stored.hash {
            RunningHash::Checkpoint(state) => saved.sha256_checkpoint = Some(state.to_vec()),
            RunningHash::Final(sha256) => {
                saved.sha256_checkpoint = None;
                saved.computed_sha256 = Some(sha256);
            }
        }
        Ok(Sent {
            completed: stored.completed,
            records,
        })
    }

    async fn send_all(
        &self,
        saved: &mut SavedUpload,
        contents: &[u8],
    ) -> Result<Vec<CompletedPart>> {
        let mut parts = Vec::new();
        for (number, part) in (1..).zip(contents.chunks(PART)) {
            parts.push(self.send(saved, number, part).await?.completed);
        }
        Ok(parts)
    }

    async fn finish(
        &self,
        saved: &SavedUpload,
        parts: &[CompletedPart],
    ) -> Result<FinishUploadOutcome> {
        Ok(self
            .multipart_upload_store()
            .resume_upload(saved)?
            .finish(parts)
            .await)
    }

    fn upload_id<'a>(&self, saved: &'a SavedUpload) -> Result<&'a str> {
        saved.s3_upload_id.as_deref().context("upload not started")
    }
}

struct Sent {
    completed: CompletedPart,
    records: u32,
}

/// An error of the caller.
#[derive(Debug, thiserror::Error)]
#[error("stopped by the caller")]
struct Stopped;

type Contents<'a> = stream::BoxStream<'a, Result<Bytes, Stopped>>;

fn chunks(contents: &[u8]) -> Contents<'_> {
    stream::iter(contents.chunks(64 * 1024 + 7))
        .map(|chunk| Ok(Bytes::copy_from_slice(chunk)))
        .boxed()
}

fn payload(size: usize) -> Vec<u8> {
    (0..size).map(|i| ((i * 31 + 7) & 0xFF) as u8).collect()
}

fn options_with_chunks(chunks_per_part: u32) -> Result<S3StoreOptions> {
    let location = test_s3_location("https://s3.example", "bucket", "prod")?;
    let encryption = test_encryption_options(StoreId::now_v7(), &[], &[]);
    Ok(S3StoreOptions {
        chunks_per_part,
        ..test_s3_store_options(location, encryption)
    })
}

#[rstest]
#[case::one_byte(16, 1, 16, 1)]
#[case::one_full_part(16, 16 * MIB, 16, 1)]
#[case::one_byte_in_the_third_part(16, 32 * MIB + 1, 16, 3)]
#[case::never_less_than_5_chunks(1, 5 * MIB + 1, 5, 2)]
#[case::last_with_the_chosen_parts(5, 50_000 * MIB, 5, 10_000)]
#[case::first_with_larger_parts(5, 50_000 * MIB + 1, 6, 8_334)]
#[case::larger_parts(16, 200 * 1024 * MIB, 21, 9_753)]
#[case::largest_file(16, 640_000 * MIB, 64, 10_000)]
fn a_file_gets_the_smallest_parts_that_fit(
    #[case] configured_chunks: u32,
    #[case] size: u64,
    #[case] chunks_per_part: u32,
    #[case] total_parts: u32,
) -> Result<()> {
    let options = options_with_chunks(configured_chunks)?;
    let plan = MultipartUploadPlan::compute(size, MAX_PART_BYTES, &options)?;
    let expected = MultipartUploadPlan {
        total_size_bytes: size,
        chunks_per_part,
        part_size_bytes: u64::from(chunks_per_part) * MIB,
        total_parts,
    };
    assert_eq!(plan, expected);
    Ok(())
}

#[test]
fn a_file_that_cannot_be_uploaded_in_parts_is_refused() -> Result<()> {
    let compute = |size, options: &S3StoreOptions| {
        MultipartUploadPlan::compute(size, MAX_PART_BYTES, options)
    };
    let is_too_large = |size, options: &S3StoreOptions| {
        matches!(compute(size, options), Err(BlobError::PayloadTooLarge(_)))
    };
    let options = options_with_chunks(5)?;
    assert!(matches!(
        compute(0, &options),
        Err(BlobError::BadRequest(_))
    ));
    assert!(is_too_large(640_000 * MIB + 1, &options));

    let with_limits = |change: fn(&mut S3Limits)| {
        let mut options = options.clone();
        change(&mut options.location.connection.limits);
        options
    };
    compute(MIB, &with_limits(|l| l.max_part_bytes = 5 * RECORD + 160))?;
    let small_parts = with_limits(|l| l.max_part_bytes = 5 * RECORD + 159);
    assert!(is_too_large(MIB, &small_parts));

    compute(MIB, &with_limits(|l| l.max_object_bytes = RECORD + 160))?;
    let small_objects = with_limits(|l| l.max_object_bytes = RECORD + 159);
    assert!(is_too_large(MIB, &small_objects));

    let few_parts = with_limits(|l| l.max_parts = NonZeroU32::MIN.saturating_add(1));
    let plan = compute(50 * MIB, &few_parts)?;
    assert_eq!((plan.chunks_per_part, plan.total_parts), (25, 2));
    let large_parts = with_limits(|l| l.min_part_bytes = 10 * RECORD);
    assert_eq!(compute(50 * MIB, &large_parts)?.chunks_per_part, 10);
    Ok(())
}

#[tokio::test]
async fn parts_of_separate_requests_become_one_readable_file() -> Result<()> {
    let uploads = TestUploads::open().await?;
    let contents = payload(2 * PART + 1024 * 1024 + 37);
    let mut saved = uploads.start(contents.len()).await?;
    assert_eq!(saved.encrypted_dek.as_ref().map(Vec::len), Some(72));

    let first = uploads.send(&mut saved, 1, &contents[..PART]).await?;
    assert_eq!(first.records, 4, "the last record of a part is not counted");
    assert_eq!(saved.sha256_checkpoint.as_ref().map(Vec::len), Some(106));
    let second = uploads
        .send(&mut saved, 2, &contents[PART..2 * PART])
        .await?;
    let third = uploads.send(&mut saved, 3, &contents[2 * PART..]).await?;
    let sha256 = saved.computed_sha256.clone().context("no hash")?;
    assert_eq!(sha256.as_str(), hex::encode(Sha256::digest(&contents)));

    let parts = [first.completed, second.completed, third.completed];
    let finished = uploads.finish(&saved, &parts).await?;
    assert!(matches!(
        finished,
        FinishUploadOutcome::Stored { etag: Some(_) }
    ));

    let object = uploads
        .mock
        .get_raw_object(&saved.s3_key)
        .context("no object")?;
    let size = contents.len() as u64;
    assert_eq!(Some(object.len() as u64), lcb2_ciphertext_len(size));
    uploads
        .store
        .verify_blob(saved.blob_id, Some(size), Some(&sha256), false)
        .await?;
    let blob_ref = BlobRef::StoreV1 {
        store: uploads.store.store_name().clone(),
        blob_id: saved.blob_id,
    };
    let mut file = uploads
        .store
        .open_range(&blob_ref, 0, None, Some(size), &sha256)
        .await?;
    let mut read = Vec::new();
    file.reader.read_to_end(&mut read).await?;
    assert!(read == contents);
    Ok(())
}

/// The caller renews the lease of an upload in `after_record`, also if the next contents take long.
#[tokio::test]
async fn a_full_record_does_not_wait_for_the_next_contents() -> Result<()> {
    let uploads = TestUploads::open().await?;
    let saved = uploads.start(PART).await?;
    let records = Cell::new(0);
    let chunk = Bytes::from(payload(1024 * 1024));
    let rest = stream::iter(0..5).map(|before| {
        assert_eq!(records.get(), before);
        Ok::<_, Stopped>(chunk.clone())
    });
    let resumed = uploads.multipart_upload_store().resume_upload(&saved)?;
    resumed
        .part(1)?
        .store(Vec::new(), Some(rest), |_| {
            records.set(records.get() + 1);
            async { Ok(()) }
        })
        .await?;
    assert_eq!(records.get(), 4);
    Ok(())
}

#[rstest]
#[case::one_byte(1)]
#[case::one_full_chunk(1024 * 1024)]
#[case::one_byte_in_the_second_chunk(1024 * 1024 + 1)]
#[case::one_full_part(PART)]
#[case::one_byte_in_the_second_part(PART + 1)]
#[case::two_full_parts(2 * PART)]
#[tokio::test]
async fn an_upload_of_any_size_can_be_read(#[case] size: usize) -> Result<()> {
    let uploads = TestUploads::open().await?;
    let contents = payload(size);
    let mut saved = uploads.start(size).await?;
    let parts = uploads.send_all(&mut saved, &contents).await?;
    let finished = uploads.finish(&saved, &parts).await?;
    assert!(matches!(finished, FinishUploadOutcome::Stored { .. }));

    let sha256 = Sha256Hex::try_new(hex::encode(Sha256::digest(&contents)))?;
    assert_eq!(saved.computed_sha256.as_ref(), Some(&sha256));
    let blob_ref = BlobRef::StoreV1 {
        store: uploads.store.store_name().clone(),
        blob_id: saved.blob_id,
    };
    let mut file = uploads
        .store
        .open_range(&blob_ref, 0, None, Some(size as u64), &sha256)
        .await?;
    let mut read = Vec::new();
    file.reader.read_to_end(&mut read).await?;
    assert!(read == contents);
    Ok(())
}

#[tokio::test]
async fn sizes_of_all_parts_add_up_to_the_object() -> Result<()> {
    let uploads = TestUploads::open().await?;
    let size = 2 * PART + 1;
    let plan = MultipartUploadPlan::compute(size as u64, MAX_PART_BYTES, uploads.store.options())?;
    let saved = uploads.start(size).await?;
    let upload = uploads.multipart_upload_store().resume_upload(&saved)?;

    let total = (1..=plan.total_parts).try_fold(0, |total, number| {
        let sizes = upload.part(number)?.sizes();
        let is_final = number == plan.total_parts;
        let before = u64::from(number - 1) * PART as u64;
        let contents = (size as u64 - before).min(PART as u64);
        let footer = if is_final { 160 } else { 0 };
        assert_eq!(sizes.expected_pt_len, contents);
        assert_eq!(
            sizes.expected_ct_len,
            contents + contents.div_ceil(1024 * 1024) * 40 + footer
        );
        assert_eq!(sizes.is_final_part, is_final);
        anyhow::Ok(total + sizes.expected_ct_len)
    })?;
    assert_eq!(Some(total), lcb2_ciphertext_len(size as u64));
    assert!(upload.part(0).is_err());
    assert!(upload.part(plan.total_parts + 1).is_err());
    Ok(())
}

#[tokio::test]
async fn sizes_that_do_not_fit_together_are_refused() -> Result<()> {
    let uploads = TestUploads::open().await?;
    let saved = uploads.start(2 * PART).await?;
    let mib = 1024 * 1024;
    let long_final_part = SavedUpload {
        total_size_bytes: saved.total_size_bytes + 2 * mib,
        ..saved.clone()
    };
    let no_final_part = SavedUpload {
        total_size_bytes: saved.part_size_bytes,
        ..saved.clone()
    };
    let other_chunks = SavedUpload {
        chunks_per_part: saved.chunks_per_part + 1,
        ..saved.clone()
    };
    [long_final_part, no_final_part, other_chunks]
        .iter()
        .try_for_each(|bad| {
            let upload = uploads.multipart_upload_store().resume_upload(bad)?;
            assert!(upload.part(1).is_err());
            assert!(upload.part(2).is_err());
            anyhow::Ok(())
        })?;
    assert!(
        uploads
            .multipart_upload_store()
            .resume_upload(&saved)?
            .part(2)
            .is_ok()
    );
    Ok(())
}

#[tokio::test]
async fn read_only_store_refuses_new_uploads_and_parts() -> Result<()> {
    let mut uploads = TestUploads::open().await?;
    let contents = payload(PART);
    let mut saved = uploads.start(contents.len()).await?;
    let parts = uploads.send_all(&mut saved, &contents).await?;

    uploads.make_read_only().await?;
    let plan = MultipartUploadPlan::compute(
        contents.len() as u64,
        MAX_PART_BYTES,
        uploads.store.options(),
    )?;
    assert!(!uploads.multipart_upload_store().accepts_uploads());
    assert!(matches!(
        uploads.multipart_upload_store().new_upload(&plan),
        Err(BlobError::Forbidden(_))
    ));
    assert!(
        uploads
            .multipart_upload_store()
            .resume_upload(&saved)?
            .part(1)
            .is_err()
    );
    let finished = uploads.finish(&saved, &parts).await?;
    assert!(matches!(finished, FinishUploadOutcome::Stored { .. }));
    Ok(())
}

#[tokio::test]
async fn failed_part_says_why_and_can_be_sent_again() -> Result<()> {
    let uploads = TestUploads::open().await?;
    let contents = payload(PART + 10);
    let mut saved = uploads.start(contents.len()).await?;
    let upload = uploads.multipart_upload_store().resume_upload(&saved)?;
    let part = upload.part(1)?;
    let go_on = |_| async { Ok::<(), Stopped>(()) };
    uploads.mock.set_record_part_attempts(true);
    let whole_parts = || -> Result<usize> {
        let id = uploads.upload_id(&saved)?;
        Ok(uploads.mock.recorded_part_attempts(id, 1).len())
    };

    let too_long = part
        .store(Vec::new(), Some(chunks(&contents)), go_on)
        .await
        .err()
        .context("too long")?;
    assert!(matches!(too_long, StorePartError::TooLong { .. }));
    assert_eq!(
        too_long.to_string(),
        "Part 1 exceeds expected 5242880 bytes."
    );

    let too_short = part
        .store(contents[..12].to_vec(), None::<Contents<'_>>, go_on)
        .await
        .err()
        .context("too short")?;
    assert!(matches!(too_short, StorePartError::TooShort { .. }));
    assert_eq!(
        too_short.to_string(),
        "Part 1 truncated: received 12 bytes, expected 5242880 bytes."
    );

    let broken = stream::iter([Ok(Bytes::from_static(b"start")), Err(Stopped)]);
    let broken = part.store(Vec::new(), Some(broken), go_on).await;
    assert!(matches!(broken, Err(StorePartError::Caller(Stopped))));

    let broken_after_all_bytes = chunks(&contents[..PART])
        .chain(stream::iter([Err(Stopped)]))
        .boxed();
    let broken = part
        .store(Vec::new(), Some(broken_after_all_bytes), go_on)
        .await;
    assert!(matches!(broken, Err(StorePartError::Caller(Stopped))));

    let stopped = part
        .store(Vec::new(), Some(chunks(&contents[..PART])), |_| async {
            Err(Stopped)
        })
        .await;
    assert!(matches!(stopped, Err(StorePartError::Caller(Stopped))));
    assert_eq!(whole_parts()?, 0, "S3 got a whole part");

    uploads
        .mock
        .inject_next_error(StatusCode::SERVICE_UNAVAILABLE, "SlowDown", "later");
    let refused = part
        .store(Vec::new(), Some(chunks(&contents[..PART])), go_on)
        .await;
    assert!(matches!(
        refused,
        Err(StorePartError::Storage(_) | StorePartError::StorageStopped)
    ));

    uploads
        .mock
        .inject_next_error(StatusCode::NOT_FOUND, "NoSuchUpload", "gone");
    let gone = part
        .store(Vec::new(), Some(chunks(&contents[..PART])), go_on)
        .await;
    assert!(matches!(gone, Err(StorePartError::UploadGone(_))));

    let parts = uploads.send_all(&mut saved, &contents).await?;
    let id = uploads.upload_id(&saved)?;
    assert!(!uploads.mock.recorded_part_attempts(id, 1).is_empty());
    let finished = uploads.finish(&saved, &parts).await?;
    assert!(matches!(finished, FinishUploadOutcome::Stored { .. }));
    let sha256 = saved.computed_sha256.context("no hash")?;
    uploads
        .store
        .verify_blob(
            saved.blob_id,
            Some(contents.len() as u64),
            Some(&sha256),
            false,
        )
        .await?;
    Ok(())
}

#[tokio::test]
async fn a_part_that_s3_ends_does_not_wait_for_the_caller() -> Result<()> {
    let uploads = TestUploads::open().await?;
    let saved = uploads.start(PART).await?;
    let upload = uploads.multipart_upload_store().resume_upload(&saved)?;
    uploads.mock.set_refuse_parts_unread(true);

    let silent: Contents<'_> = stream::pending().boxed();
    let part = upload.part(1)?;
    let storing = part.store(vec![1; 12], Some(silent), |_| async { Ok(()) });
    let ended = tokio::time::timeout(Duration::from_secs(10), storing)
        .await
        .context("still waits for the caller")?;
    assert!(matches!(
        ended,
        Err(StorePartError::Storage(S3Error::HttpStatus {
            status: 503,
            ..
        }))
    ));
    Ok(())
}

#[tokio::test]
async fn unusable_state_stops_a_part_before_s3() -> Result<()> {
    let uploads = TestUploads::open().await?;
    let saved = uploads.start(2 * PART).await?;
    let go_on = |_| async { Ok::<(), Stopped>(()) };
    uploads.mock.reset_request_count();

    let other_size = SavedUpload {
        total_size_bytes: saved.total_size_bytes - 1,
        ..saved.clone()
    };
    let no_key = SavedUpload {
        encrypted_dek: None,
        ..saved.clone()
    };
    for bad in [other_size, no_key] {
        let upload = uploads.multipart_upload_store().resume_upload(&bad)?;
        let result = upload
            .part(1)?
            .store(Vec::new(), Some(chunks(&[0; 12])), go_on)
            .await;
        assert!(matches!(result, Err(StorePartError::Internal(_))));
    }

    let missing = uploads.multipart_upload_store().resume_upload(&saved)?;
    let missing = missing
        .part(2)?
        .store(Vec::new(), Some(chunks(&[0; 12])), go_on)
        .await;
    assert!(matches!(missing, Err(StorePartError::Internal(_))));

    let corrupt = uploads
        .multipart_upload_store()
        .resume_upload(&SavedUpload {
            sha256_checkpoint: Some(vec![0xFF; 106]),
            ..saved
        })?;
    let corrupt = corrupt
        .part(2)?
        .store(Vec::new(), Some(chunks(&[0; 12])), go_on)
        .await;
    assert!(matches!(corrupt, Err(StorePartError::Internal(_))));
    assert_eq!(uploads.mock.request_count(), 0);
    Ok(())
}

#[tokio::test]
async fn resume_refuses_another_store_prefix_or_key() -> Result<()> {
    let uploads = TestUploads::open().await?;
    let saved = uploads.start(PART).await?;
    let resume = |saved: SavedUpload| uploads.multipart_upload_store().resume_upload(&saved).err();

    assert!(resume(saved.clone()).is_none());
    assert!(matches!(
        resume(SavedUpload {
            store_id: StoreId::now_v7(),
            ..saved.clone()
        }),
        Some(ResumeUploadError::OtherStore)
    ));
    assert!(matches!(
        resume(SavedUpload {
            s3_key: format!("old/{}", saved.s3_key),
            ..saved.clone()
        }),
        Some(ResumeUploadError::OtherPrefix)
    ));
    assert!(matches!(
        resume(SavedUpload {
            gen_id: GenerationId::try_from(2)?,
            ..saved.clone()
        }),
        Some(ResumeUploadError::GenerationNotLoaded)
    ));
    assert!(matches!(
        resume(SavedUpload {
            gen_commitment: GenerationCommitment::try_new("ab".repeat(32))?,
            ..saved.clone()
        }),
        Some(ResumeUploadError::OtherKey)
    ));
    assert!(matches!(
        resume(SavedUpload {
            s3_upload_id: None,
            ..saved
        }),
        Some(ResumeUploadError::Internal(_))
    ));
    Ok(())
}

#[tokio::test]
async fn lost_answer_to_finish_is_settled_by_the_footer() -> Result<()> {
    let uploads = TestUploads::open().await?;
    let contents = payload(PART + 10);
    let mut saved = uploads.start(contents.len()).await?;
    let parts = uploads.send_all(&mut saved, &contents).await?;

    uploads.mock.inject_next_error(
        StatusCode::INTERNAL_SERVER_ERROR,
        "InternalError",
        "try again",
    );
    let failed = uploads.finish(&saved, &parts).await?;
    assert!(matches!(failed, FinishUploadOutcome::NotFinished(_)));

    uploads
        .mock
        .finalize_multipart_upload_out_of_band(uploads.upload_id(&saved)?)
        .context("upload is not open")?;
    uploads
        .mock
        .inject_next_error(StatusCode::NOT_FOUND, "NoSuchUpload", "gone");
    uploads
        .mock
        .inject_next_error(StatusCode::FORBIDDEN, "AccessDenied", "not now");
    let unchecked = uploads.finish(&saved, &parts).await?;
    assert!(matches!(unchecked, FinishUploadOutcome::Unchecked(_)));
    let stored = uploads.finish(&saved, &parts).await?;
    assert!(matches!(stored, FinishUploadOutcome::Stored { .. }));

    let other_file = SavedUpload {
        computed_sha256: Some(Sha256Hex::try_new("0".repeat(64))?),
        ..saved.clone()
    };
    let damaged = uploads.finish(&other_file, &parts).await?;
    assert!(matches!(damaged, FinishUploadOutcome::Damaged(_)));

    assert!(
        uploads
            .mock
            .mutate_object_bytes(&saved.s3_key, true, |bytes| bytes.push(0))
    );
    let longer = uploads.finish(&saved, &parts).await?;
    assert!(matches!(longer, FinishUploadOutcome::Damaged(_)));

    assert!(
        uploads
            .mock
            .mutate_object_bytes(&saved.s3_key, true, |bytes| {
                bytes.pop();
                if let Some(last) = bytes.last_mut() {
                    *last ^= 1;
                }
            })
    );
    let damaged = uploads.finish(&saved, &parts).await?;
    assert!(matches!(damaged, FinishUploadOutcome::Damaged(_)));
    assert!(uploads.mock.get_raw_object(&saved.s3_key).is_some());

    assert!(
        uploads
            .mock
            .mutate_object_bytes(&saved.s3_key, true, |bytes| bytes.clear())
    );
    let empty = uploads.finish(&saved, &parts).await?;
    assert!(matches!(empty, FinishUploadOutcome::Damaged(_)));

    uploads
        .store
        .gc_store()
        .delete_uploaded_object(&saved.s3_key)
        .await?;
    let absent = uploads.finish(&saved, &parts).await?;
    assert!(matches!(absent, FinishUploadOutcome::Absent));
    Ok(())
}

#[tokio::test]
async fn a_footer_that_comes_too_slowly_does_not_end_the_upload() -> Result<()> {
    let mut uploads = TestUploads::open().await?;
    let contents = payload(100);
    let mut saved = uploads.start(contents.len()).await?;
    let parts = uploads.send_all(&mut saved, &contents).await?;
    let stored = uploads.finish(&saved, &parts).await?;
    assert!(matches!(stored, FinishUploadOutcome::Stored { .. }));

    let usual = uploads.store.options().location.connection.request_timeout;
    uploads
        .reopen(|options| options.location.connection.request_timeout = Duration::from_secs(1))
        .await?;
    uploads.mock.set_drip_bodies(true);
    let unchecked = uploads.finish(&saved, &parts).await?;
    assert!(
        matches!(
            unchecked,
            FinishUploadOutcome::Unchecked(S3Error::AnswerTimeout(_))
        ),
        "{unchecked:?}"
    );

    uploads.mock.set_drip_bodies(false);
    uploads
        .reopen(|options| options.location.connection.request_timeout = usual)
        .await?;
    let stored = uploads.finish(&saved, &parts).await?;
    assert!(matches!(stored, FinishUploadOutcome::Stored { .. }));
    Ok(())
}

#[tokio::test]
async fn finish_says_what_went_wrong() -> Result<()> {
    let uploads = TestUploads::open().await?;
    let contents = payload(PART);
    let mut saved = uploads.start(contents.len()).await?;
    let parts = uploads.send_all(&mut saved, &contents).await?;

    uploads
        .mock
        .inject_next_error(StatusCode::BAD_REQUEST, "InvalidPart", "no");
    let rejected = uploads.finish(&saved, &parts).await?;
    assert!(matches!(rejected, FinishUploadOutcome::Rejected(_)));

    // Only an answer of S3 itself says that it stopped, not one of a proxy.
    for (code, stopped) in [("SlowDown", true), ("", false)] {
        uploads
            .mock
            .inject_next_error(StatusCode::SERVICE_UNAVAILABLE, code, "later");
        let finished = uploads.finish(&saved, &parts).await?;
        assert_eq!(
            matches!(finished, FinishUploadOutcome::NotFinished(_)),
            stopped,
            "{finished:?}"
        );
        assert_eq!(
            matches!(finished, FinishUploadOutcome::Uncertain(_)),
            !stopped,
            "{finished:?}"
        );
    }

    Ok(())
}

#[tokio::test]
async fn abort_drops_the_parts_and_can_be_repeated() -> Result<()> {
    let uploads = TestUploads::open().await?;
    let contents = payload(PART);
    let mut saved = uploads.start(2 * PART).await?;
    uploads.send(&mut saved, 1, &contents).await?;
    assert_eq!(uploads.mock.active_multipart_uploads(), 1);
    let id = uploads.upload_id(&saved)?;
    uploads
        .multipart_upload_store()
        .abort_upload(&saved.s3_key, id)
        .await?;
    assert_eq!(uploads.mock.active_multipart_uploads(), 0);
    uploads
        .multipart_upload_store()
        .abort_upload(&saved.s3_key, id)
        .await?;
    Ok(())
}

#[tokio::test]
async fn the_caller_learns_which_files_are_sent_in_parts() -> Result<()> {
    let uploads = TestUploads::open().await?;
    let cutoff = uploads.store.options().upload_cutoff_bytes;
    assert_eq!(uploads.multipart_upload_store().cutoff_bytes(), cutoff);
    Ok(())
}

#[tokio::test]
async fn the_object_of_an_upload_can_be_deleted() -> Result<()> {
    let uploads = TestUploads::open().await?;
    let saved = uploads.start(PART).await?;
    uploads.mock.put_raw_object(&saved.s3_key, vec![1]);
    uploads
        .multipart_upload_store()
        .delete_uploaded_object(&saved.s3_key)
        .await?;
    assert_eq!(uploads.mock.get_raw_object(&saved.s3_key), None);
    Ok(())
}

#[tokio::test]
async fn cleanup_refuses_everything_but_the_files_of_its_store() -> Result<()> {
    let uploads = TestUploads::open().await?;
    let contents = payload(PART);
    let mut saved = uploads.start(2 * PART).await?;
    uploads.send(&mut saved, 1, &contents).await?;
    let upload_id = uploads.upload_id(&saved)?;
    let location = &uploads.store.options().location;
    let key_file = location.gen_key_object_key(GenerationId::FIRST);
    let blobs = saved
        .s3_key
        .strip_suffix(&saved.blob_id.to_string())
        .context("the key ends with the ID")?;
    let folder = blobs.split("blobs/").next().context("no prefix")?;
    let refused = [
        key_file.clone(),
        format!("other/{}", saved.s3_key),
        format!("{blobs}../../../keys/gen-1.age"),
        format!("{folder}blobs/00/{}", saved.blob_id),
        format!("{folder}blobs/"),
        String::new(),
    ];
    assert!(uploads.mock.get_raw_object(&key_file).is_some());

    uploads.mock.reset_request_count();
    let cleanup = uploads.multipart_upload_store();
    for key in &refused {
        let deleted = cleanup.delete_uploaded_object(key).await;
        assert!(
            matches!(deleted, Err(UploadCleanupError::OtherObject { .. })),
            "{key}"
        );
        let aborted = cleanup.abort_upload(key, upload_id).await;
        assert!(
            matches!(aborted, Err(UploadCleanupError::OtherObject { .. })),
            "{key}"
        );
    }
    assert_eq!(uploads.mock.request_count(), 0);
    assert!(uploads.mock.get_raw_object(&key_file).is_some());
    assert_eq!(uploads.mock.active_multipart_uploads(), 1);
    Ok(())
}
