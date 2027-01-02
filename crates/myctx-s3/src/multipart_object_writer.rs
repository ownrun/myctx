//! Writes an object of unknown size in parts.

use std::num::NonZeroUsize;

use bytes::Bytes;

use crate::answers::CompletedPart;
use crate::client::S3Client;
use crate::error::S3Error;

/// Writes an object whose size nobody knows yet, in parts. A part is in memory until S3 has it, so that it can be sent
/// again.
///
/// The object exists only after [`Self::finish`]. Without it, the parts are deleted: [`Self::abort`] waits for that, and
/// dropping the writer starts it in the background. If S3 cannot be reached or the program stops, they stay until a
/// lifecycle rule of the bucket deletes them.
///
/// After a part that failed, or that nobody waited for, only the clean-up is left: the object would miss that part.
pub struct MultipartObjectWriter {
    client: S3Client,
    key: String,
    upload_id: String,
    part_bytes: NonZeroUsize,
    buffer: Vec<u8>,
    /// Parts whose request began. One is missing if `sent` has fewer.
    begun: u32,
    sent: Vec<CompletedPart>,
    /// Whether S3 may still have parts to delete.
    is_open: bool,
}

/// Which request failed.
#[derive(Debug, thiserror::Error)]
pub enum MultipartObjectWriterError {
    #[error("S3 CreateMultipartUpload failed")]
    Start(#[source] S3Error),
    #[error("S3 UploadPart {number} failed")]
    Part {
        number: u32,
        #[source]
        source: S3Error,
    },
    #[error("S3 part {0} is missing, because sending it failed or was cancelled before")]
    Missing(u32),
    /// If the answer was lost, the object can exist.
    #[error("S3 CompleteMultipartUpload failed")]
    Join(#[source] S3Error),
}

impl MultipartObjectWriter {
    /// S3 refuses parts of less than [`S3Limits::min_part_bytes`](crate::S3Limits::min_part_bytes), except the last one,
    /// and more than [`S3Limits::max_parts`](crate::S3Limits::max_parts).
    pub async fn start(
        client: S3Client,
        key: String,
        part_bytes: NonZeroUsize,
    ) -> Result<Self, MultipartObjectWriterError> {
        let upload_id = client
            .create_multipart_upload(&key)
            .await
            .map_err(MultipartObjectWriterError::Start)?;
        Ok(Self {
            client,
            key,
            upload_id,
            part_bytes,
            buffer: Vec::new(),
            begun: 0,
            sent: Vec::new(),
            is_open: true,
        })
    }

    /// Append the next bytes to it, and then call [`Self::send_full_parts`]. So they need not be copied.
    pub fn buffer(&mut self) -> &mut Vec<u8> {
        &mut self.buffer
    }

    pub async fn send_full_parts(&mut self) -> Result<(), MultipartObjectWriterError> {
        while self.buffer.len() >= self.part_bytes.get() {
            let rest = self.buffer.split_off(self.part_bytes.get());
            let part = std::mem::replace(&mut self.buffer, rest);
            self.send(part).await?;
        }
        Ok(())
    }

    /// Sends the rest of the buffer as the last part, and joins the parts. Deletes them if that fails.
    ///
    /// After [`MultipartObjectWriterError::Join`] the object can exist, if only the answer of S3 was lost.
    pub async fn finish(mut self) -> Result<(), MultipartObjectWriterError> {
        let joined = self.send_last_and_join().await;
        if joined.is_ok() {
            self.is_open = false;
        } else {
            self.abort().await;
        }
        joined
    }

    /// Deletes the parts. It logs an error, because the caller has one already.
    pub async fn abort(mut self) {
        abort_and_log(&self.client, &self.key, &self.upload_id).await;
        // Only now, so that dropping this still aborts if nobody waits for the answer.
        self.is_open = false;
    }

    async fn send_last_and_join(&mut self) -> Result<(), MultipartObjectWriterError> {
        let last = std::mem::take(&mut self.buffer);
        if !last.is_empty() || self.begun == 0 {
            self.send(last).await?;
        }
        self.refuse_missing_part()?;
        self.client
            .complete_multipart_upload(&self.key, &self.upload_id, &self.sent)
            .await
            .map_err(MultipartObjectWriterError::Join)?;
        Ok(())
    }

    async fn send(&mut self, part: Vec<u8>) -> Result<(), MultipartObjectWriterError> {
        self.refuse_missing_part()?;
        self.begun += 1;
        let number = self.begun;
        let sent = self
            .client
            .upload_part(&self.key, &self.upload_id, number, Bytes::from(part))
            .await
            .map_err(|source| MultipartObjectWriterError::Part { number, source })?;
        self.sent.push(sent);
        Ok(())
    }

    fn refuse_missing_part(&self) -> Result<(), MultipartObjectWriterError> {
        if self.sent.len() < self.begun as usize {
            return Err(MultipartObjectWriterError::Missing(self.begun));
        }
        Ok(())
    }
}

impl Drop for MultipartObjectWriter {
    fn drop(&mut self) {
        if !self.is_open {
            return;
        }
        let client = self.client.clone();
        let key = std::mem::take(&mut self.key);
        let upload_id = std::mem::take(&mut self.upload_id);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move { abort_and_log(&client, &key, &upload_id).await });
        } else {
            tracing::warn!(%key, %upload_id, "cannot abort S3 multipart upload without a runtime");
        }
    }
}

async fn abort_and_log(client: &S3Client, key: &str, upload_id: &str) {
    if let Err(err) = client.abort_unpublished_upload(key, upload_id).await {
        let error = format!("{:#}", anyhow::Error::from(err));
        tracing::warn!(key, upload_id, error, "failed to abort S3 multipart upload");
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use anyhow::{Context as _, Result};
    use futures_util::FutureExt as _;
    use http::StatusCode;
    use myctx_test_stores::MockS3Server;
    use rstest::rstest;

    use super::*;
    use crate::client::tests::test_s3_connection_and_creds;

    async fn start(part_bytes: usize) -> Result<(MockS3Server, MultipartObjectWriter)> {
        let mock = MockS3Server::start_with_min_part_bytes("object-writer", 0).await?;
        let (connection, credentials) =
            test_s3_connection_and_creds(mock.endpoint(), mock.bucket(), 10)?;
        let client = S3Client::new(&connection, &credentials)?;
        let part_bytes = NonZeroUsize::new(part_bytes).context("no size")?;
        let writer = MultipartObjectWriter::start(client, "a/file".to_string(), part_bytes).await?;
        Ok((mock, writer))
    }

    #[rstest]
    #[case::nothing(0, 1)]
    #[case::less_than_a_part(9, 1)]
    #[case::exactly_a_part(10, 1)]
    #[case::exactly_two_parts(20, 2)]
    #[case::two_parts_and_a_rest(23, 3)]
    #[tokio::test]
    async fn the_parts_give_the_object(#[case] size: u8, #[case] parts: usize) -> Result<()> {
        let contents: Vec<u8> = (0..size).collect();
        let (mock, mut writer) = start(10).await?;
        for piece in contents.chunks(4) {
            writer.buffer().extend_from_slice(piece);
            writer.send_full_parts().await?;
            assert!(writer.buffer().len() < 10);
        }
        assert_eq!(mock.get_raw_object("a/file"), None);
        writer.finish().await?;
        assert_eq!(mock.get_raw_object("a/file"), Some(contents));
        // Dropping a finished writer deletes nothing. To start, each part, and to join.
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(mock.request_count(), 1 + parts + 1);
        Ok(())
    }

    #[tokio::test]
    async fn many_parts_at_once_are_sent_one_by_one() -> Result<()> {
        let (mock, mut writer) = start(10).await?;
        writer.buffer().extend(0..35);
        writer.send_full_parts().await?;
        assert_eq!(writer.sent.len(), 3);
        writer.finish().await?;
        assert_eq!(mock.get_raw_object("a/file"), Some((0..35).collect()));
        Ok(())
    }

    #[tokio::test]
    async fn a_part_that_fails_is_named_and_the_parts_are_deleted() -> Result<()> {
        let (mock, mut writer) = start(10).await?;
        writer.buffer().extend(0..15);
        writer.send_full_parts().await?;
        mock.inject_next_error(StatusCode::FORBIDDEN, "AccessDenied", "not now");
        let finished = writer.finish().await;
        assert!(matches!(
            finished,
            Err(MultipartObjectWriterError::Part { number: 2, .. })
        ));
        assert_eq!(mock.active_multipart_uploads(), 0);
        assert_eq!(mock.get_raw_object("a/file"), None);
        Ok(())
    }

    #[rstest]
    #[case::failed(true)]
    #[case::cancelled(false)]
    #[tokio::test]
    async fn no_object_is_made_without_a_part(
        #[case] fails: bool,
        #[values(0, 5, 10)] more: usize,
    ) -> Result<()> {
        let (mock, mut writer) = start(10).await?;
        writer.buffer().extend(0..10);
        if fails {
            mock.inject_next_error(StatusCode::FORBIDDEN, "AccessDenied", "not now");
            assert!(writer.send_full_parts().await.is_err());
        } else {
            assert!(writer.send_full_parts().now_or_never().is_none());
        }
        writer.buffer().resize(more, 1);
        let sent = writer.send_full_parts().await;
        assert_eq!(sent.is_err(), more == 10, "{sent:?}");
        let finished = writer.finish().await;
        assert!(
            matches!(finished, Err(MultipartObjectWriterError::Missing(1))),
            "{finished:?}"
        );
        assert_eq!(mock.get_raw_object("a/file"), None);
        assert_eq!(mock.active_multipart_uploads(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn parts_that_cannot_be_joined_are_deleted() -> Result<()> {
        let (mock, mut writer) = start(10).await?;
        writer.buffer().extend(0..5);
        mock.inject_complete_http200_error("InternalError", "not now");
        assert!(matches!(
            writer.finish().await,
            Err(MultipartObjectWriterError::Join(_))
        ));
        assert_eq!(mock.active_multipart_uploads(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn dropping_the_writer_deletes_the_parts() -> Result<()> {
        let (mock, writer) = start(10).await?;
        assert_eq!(mock.active_multipart_uploads(), 1);
        drop(writer);
        let deleted = async {
            while mock.active_multipart_uploads() > 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(10), deleted).await?;
        Ok(())
    }
}
