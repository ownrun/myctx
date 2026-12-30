use anyhow::{Context as _, Result};
use bytes::Bytes;
use http::StatusCode;
use myctx_types::blob::LCB2_FULL_RECORD_BYTES;

use super::client::S3Client;
use super::types::PutCondition;
use crate::options::{S3Connection, S3Credentials};

// ============================================================================
// RFC 0006 Section 6.1 Provider Qualification Test Suite
// ============================================================================

/// Result of [`run_s3_provider_qualification`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct S3QualificationReport {
    /// Whether the backend enforced conditional `PutObject` headers (`If-None-Match: *` / `If-Match`).
    /// `false` when the backend returned `501 NotImplemented` (e.g. Backblaze B2), in which case
    /// key-management commands automatically fall back to `HeadObject` pre-checks.
    pub conditional_put: bool,
}

/// Automated S3 Provider Qualification Suite (RFC 0006 Section 6.1).
///
/// Proves that the target S3 backend genuinely enforces:
/// 1. `PutObject` `If-None-Match: *` -> `412 Precondition Failed` on existing key, and `If-Match`
///    CAS (`412` on stale ETag, `200` on live ETag) -- or if the provider explicitly returns
///    `501 NotImplemented` (e.g. Backblaze B2), records `conditional_put = false` and verifies
///    unconditional `PutObject` + ETag updates instead.
/// 2. `GetObject` `Range` + `If-Match` -> `206` on live ETag, `412` on stale ETag, `416` on OOB range.
/// 3. `HeadObject` metadata & `404` -> `None`.
/// 4. Equal-size non-final multipart upload (`K = 5` `LCB2` records = `5_243_080` B/part >= 5 MiB)
///    + `CompleteMultipartUpload` + `AbortMultipartUpload`.
/// 5. Paginated `ListObjectsV2` (`IsTruncated` + `continuation-token`).
/// 6. `DeleteObjects` (`Content-MD5` + zero partial `<Error>`).
pub async fn run_s3_provider_qualification(
    connection: &S3Connection,
    credentials: &S3Credentials,
    key_prefix: &str,
) -> Result<S3QualificationReport> {
    let client = &S3Client::new(connection, credentials)?;
    let prefix = key_prefix.trim_matches('/');
    let qualify_key = |suffix: &str| {
        if prefix.is_empty() {
            suffix.to_string()
        } else {
            format!("{prefix}/{suffix}")
        }
    };

    let run_id = uuid::Uuid::now_v7();
    let base_prefix = qualify_key(&format!("qualify-{run_id}"));
    let cas_key = format!("{base_prefix}/cas.bin");
    let mpu_key = format!("{base_prefix}/mpu.bin");
    let abort_key = format!("{base_prefix}/abort.bin");

    let mut open_mpu: Option<(String, String)> = None;
    let res: Result<S3QualificationReport> = async {
        let v2_bytes = Bytes::from_static(b"0123456789abcdef");
        let stale_etag = "\"00000000000000000000000000000000\"";

        // 1-4. Try strict conditional PutObject first; fall back automatically only on explicit 501 NotImplemented.
        let (put2, conditional_put) = match client
            .put_object(
                &cas_key,
                Bytes::from_static(b"v1-payload-bytes"),
                Some("application/octet-stream"),
                PutCondition::IfNoneMatchStar,
            )
            .await
        {
            Ok(put1) => {
                // 2. Second PutObject If-None-Match: * MUST fail with 412 Precondition Failed
                let dup_err = client
                    .put_object(
                        &cas_key,
                        Bytes::from_static(b"overwrite-attempt"),
                        None,
                        PutCondition::IfNoneMatchStar,
                    )
                    .await
                    .err()
                    .context("qualification: provider ignored If-None-Match: * on existing key!")?;
                if !dup_err.is_precondition_failed() {
                    return Err(dup_err).context(
                        "qualification: expected 412 PreconditionFailed for If-None-Match: *",
                    );
                }

                // 3. PutObject with stale If-Match MUST fail with 412
                let stale_err = client
                    .put_object(
                        &cas_key,
                        Bytes::from_static(b"stale-cas"),
                        None,
                        PutCondition::IfMatch(stale_etag.to_string()),
                    )
                    .await
                    .err()
                    .context("qualification: provider ignored stale If-Match on PutObject!")?;
                if !stale_err.is_precondition_failed() {
                    return Err(stale_err).context(
                        "qualification: expected 412 PreconditionFailed for stale If-Match",
                    );
                }

                // 4. PutObject with live If-Match succeeds
                let put2 = client
                    .put_object(
                        &cas_key,
                        v2_bytes.clone(),
                        Some("application/octet-stream"),
                        PutCondition::IfMatch(put1.etag.clone()),
                    )
                    .await
                    .context("qualification: PutObject with live If-Match failed")?;
                (put2, true)
            }
            Err(err) if err.is_not_implemented() => {
                tracing::warn!(
                    bucket = client.bucket(),
                    "S3 provider returned 501 NotImplemented for conditional PutObject; \
                     qualifying with unconditional PutObject (enable bucket versioning)"
                );
                let _put1 = client
                    .put_object(
                        &cas_key,
                        Bytes::from_static(b"v1-payload-bytes"),
                        Some("application/octet-stream"),
                        PutCondition::None,
                    )
                    .await
                    .context("qualification: initial unconditional PutObject failed")?;
                let put2 = client
                    .put_object(
                        &cas_key,
                        v2_bytes.clone(),
                        Some("application/octet-stream"),
                        PutCondition::None,
                    )
                    .await
                    .context("qualification: unconditional overwrite PutObject failed")?;
                (put2, false)
            }
            Err(err) => {
                return Err(anyhow::Error::new(err))
                    .context("qualification: initial PutObject If-None-Match: * failed");
            }
        };

        // 5. GetObject Range + live If-Match -> 206 Partial Content
        let got_range = client
            .get_object(&cas_key, Some("bytes=2-5"), Some(&put2.etag))
            .await
            .context("qualification: GetObject Range + If-Match failed")?;
        if got_range.status != StatusCode::PARTIAL_CONTENT {
            anyhow::bail!("qualification: expected 206, got {}", got_range.status);
        }
        let cr = got_range
            .content_range
            .context("qualification: Range GET missing Content-Range")?;
        if cr.start != 2 || cr.end_inclusive != 5 || cr.total != 16 {
            anyhow::bail!("qualification: unexpected Content-Range {cr:?}");
        }
        let slice = got_range
            .into_bytes_bounded(64)
            .await
            .context("qualification: reading Range slice failed")?;
        if slice.as_ref() != b"2345" {
            anyhow::bail!("qualification: unexpected Range bytes {slice:?}");
        }

        // 6. GetObject Range + stale If-Match -> 412
        let get_stale = client
            .get_object(&cas_key, Some("bytes=0-3"), Some(stale_etag))
            .await
            .err()
            .context("qualification: provider ignored stale If-Match on GetObject!")?;
        if !get_stale.is_precondition_failed() {
            return Err(get_stale).context("qualification: expected 412 for GetObject stale If-Match");
        }

        // 7. GetObject out-of-bounds Range -> 416
        let get_oob = client
            .get_object(&cas_key, Some("bytes=100-200"), None)
            .await
            .err()
            .context("qualification: provider did not return 416 for OOB range!")?;
        if !get_oob.is_range_not_satisfiable() {
            return Err(get_oob).context("qualification: expected 416 for OOB range");
        }

        // 8. HeadObject existing & missing
        let head = client
            .head_object(&cas_key)
            .await
            .context("qualification: HeadObject failed")?
            .context("qualification: HeadObject returned None for existing key")?;
        if head.content_length != 16 {
            anyhow::bail!(
                "qualification: HeadObject content_length {} != 16",
                head.content_length
            );
        }
        if client
            .head_object(&format!("{base_prefix}/does-not-exist"))
            .await
            .context("qualification: HeadObject missing key failed")?
            .is_some()
        {
            anyhow::bail!("qualification: HeadObject returned Some for missing key");
        }

        // 9. Equal-size non-final multipart upload (K = 5 LCB2 records = 5_243_080 B >= 5 MiB)
        let non_final_len = (5 * LCB2_FULL_RECORD_BYTES) as usize;
        let p1_bytes = Bytes::from(vec![0xAAu8; non_final_len]);
        let p2_bytes = Bytes::from(vec![0xBBu8; non_final_len]);
        let p3_bytes = Bytes::from(vec![0xCCu8; 256]);
        let upload_id = client
            .create_multipart_upload(&mpu_key, Some("application/octet-stream"))
            .await
            .context("qualification: CreateMultipartUpload failed")?;
        open_mpu = Some((mpu_key.clone(), upload_id.clone()));
        let c1 = client
            .upload_part(&mpu_key, &upload_id, 1, p1_bytes)
            .await
            .context("qualification: UploadPart 1 failed")?;
        let c2 = client
            .upload_part(&mpu_key, &upload_id, 2, p2_bytes)
            .await
            .context("qualification: UploadPart 2 failed")?;
        let c3 = client
            .upload_part(&mpu_key, &upload_id, 3, p3_bytes)
            .await
            .context("qualification: UploadPart 3 failed")?;
        let _completed = client
            .complete_multipart_upload(&mpu_key, &upload_id, &[c1, c2, c3])
            .await
            .context("qualification: CompleteMultipartUpload failed")?;
        open_mpu = None;

        let mpu_head = client
            .head_object(&mpu_key)
            .await
            .context("qualification: HeadObject on completed MPU failed")?
            .context("qualification: completed MPU missing")?;
        let expected_mpu_len = (non_final_len as u64) * 2 + 256;
        if mpu_head.content_length != expected_mpu_len {
            anyhow::bail!(
                "qualification: completed MPU length {} != {expected_mpu_len}",
                mpu_head.content_length
            );
        }

        // 10. AbortMultipartUpload (+ idempotent second abort tolerating NoSuchUpload)
        let abort_uid = client
            .create_multipart_upload(&abort_key, None)
            .await
            .context("qualification: CreateMultipartUpload for abort failed")?;
        open_mpu = Some((abort_key.clone(), abort_uid.clone()));
        client
            .abort_multipart_upload(&abort_key, &abort_uid)
            .await
            .context("qualification: AbortMultipartUpload failed")?;
        open_mpu = None;
        client
            .abort_multipart_upload(&abort_key, &abort_uid)
            .await
            .context("qualification: second AbortMultipartUpload should tolerate NoSuchUpload")?;

        // 11. ListObjectsV2 pagination with max_keys = 1
        let mut listed_keys = Vec::new();
        let mut cursor: Option<String> = None;
        let mut pages = 0usize;
        loop {
            let page = client
                .list_objects_v2(&format!("{base_prefix}/"), cursor.as_deref(), 1)
                .await
                .context("qualification: ListObjectsV2 failed")?;
            pages += 1;
            page.objects.into_iter().for_each(|obj| {
                listed_keys.push(obj.key);
            });
            if !page.is_truncated {
                break;
            }
            cursor = page.next_continuation_token;
            if cursor.is_none() || pages > 10 {
                anyhow::bail!("qualification: ListObjectsV2 truncated without valid continuation token");
            }
        }
        listed_keys.sort();
        let mut expected_keys = vec![cas_key.clone(), mpu_key.clone()];
        expected_keys.sort();
        if listed_keys != expected_keys {
            anyhow::bail!(
                "qualification: ListObjectsV2 keys mismatch: got {listed_keys:?}, expected {expected_keys:?}"
            );
        }

        // 12. DeleteObjects (with Content-MD5) cleans up all qualification objects
        let del = client
            .delete_objects(&expected_keys)
            .await
            .context("qualification: DeleteObjects failed")?;
        if !del.errors.is_empty() {
            anyhow::bail!(
                "qualification: DeleteObjects reported errors: {:?}",
                del.errors
            );
        }
        for k in &expected_keys {
            if client.head_object(k).await?.is_some() {
                anyhow::bail!("qualification: key {k} still exists after DeleteObjects");
            }
        }
        Ok(S3QualificationReport { conditional_put })
    }
    .await;

    if res.is_err() {
        // Best-effort cleanup so failed probes never strand billable MPUs or stray objects.
        if let Some((k, uid)) = open_mpu
            && let Err(err) = client.abort_multipart_upload(&k, &uid).await
        {
            tracing::warn!(key = %k, upload_id = %uid, error = %format!("{:#}", anyhow::Error::from(err)), "failed to abort probe multipart upload");
        }
        if let Err(err) = client.delete_objects(&[cas_key, mpu_key, abort_key]).await {
            tracing::warn!(error = %format!("{:#}", anyhow::Error::from(err)), "failed to delete probe objects");
        }
    }

    res
}
