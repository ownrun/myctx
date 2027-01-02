use std::sync::Arc;

use futures_util::{FutureExt as _, StreamExt as _};
use myctx_blobs::BlobStore as _;
use tokio::io::AsyncWriteExt as _;

use super::*;
use crate::test_support::{local_files, stored_files};

fn just_before_timeout() -> anyhow::Result<Duration> {
    DOWNLOAD_IDLE_TIMEOUT
        .checked_sub(Duration::from_secs(1))
        .ok_or_else(|| anyhow::anyhow!("download timeout shorter than test margin"))
}

async fn pump_response(transfers: &FileTransfers, chunks: usize) -> anyhow::Result<Response> {
    let reader = std::io::Cursor::new(vec![7u8; chunks * DOWNLOAD_CHUNK_BYTES]);
    Ok(streaming_blob_response(
        StatusCode::OK,
        reader,
        transfers.acquire().await?,
        None,
    ))
}

#[tokio::test(start_paused = true)]
async fn stalled_download_releases_permit_and_fails_body() -> anyhow::Result<()> {
    let fixture = local_files()?;
    let transfers = &fixture.transfers;
    let resp = pump_response(transfers, 3).await?;

    tokio::time::sleep(just_before_timeout()?).await;
    assert!(transfers.acquire().now_or_never().is_none());
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(matches!(transfers.acquire().now_or_never(), Some(Ok(_))));

    // A client that reads again gets an error, not a clean end of stream.
    assert!(
        axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .is_err()
    );
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_stalled_download_finishes_before_the_client_reads_again() -> anyhow::Result<()> {
    use anyhow::Context as _;

    let fixture = local_files()?;
    let (mut writer, reader) = tokio::io::duplex(2 * DOWNLOAD_CHUNK_BYTES);
    let first = vec![7; DOWNLOAD_CHUNK_BYTES];
    let second = vec![8; DOWNLOAD_CHUNK_BYTES];
    writer.write_all(&first).await?;
    writer.write_all(&second).await?;
    let mut chunks = download_chunks(reader, fixture.transfers.acquire().await?);

    tokio::time::sleep(just_before_timeout()?).await;
    assert_eq!(chunks.len(), 1);
    assert!(!chunks.is_closed());
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(chunks.is_closed());
    assert!(writer.write_all(b"more").await.is_err());

    let sent = chunks.recv().await.context("missing first chunk")??;
    assert_eq!(sent.as_ref(), first.as_slice());
    let stopped = chunks.recv().await.context("missing timeout")?;
    assert!(matches!(stopped, Err(err) if err.kind() == std::io::ErrorKind::TimedOut));
    assert!(chunks.recv().await.is_none());
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn slow_but_progressing_download_completes() -> anyhow::Result<()> {
    let fixture = local_files()?;
    let transfers = &fixture.transfers;
    let started = tokio::time::Instant::now();
    let mut body = pump_response(transfers, 4)
        .await?
        .into_body()
        .into_data_stream();

    let mut total = 0;
    while let Some(frame) = body.next().await {
        total += frame?.len();
        tokio::time::sleep(just_before_timeout()?).await;
    }
    assert_eq!(total, 4 * DOWNLOAD_CHUNK_BYTES);
    assert!(started.elapsed() > 2 * DOWNLOAD_IDLE_TIMEOUT);
    assert!(matches!(transfers.acquire().now_or_never(), Some(Ok(_))));
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn dropped_download_body_releases_permit() -> anyhow::Result<()> {
    let fixture = local_files()?;
    let transfers = &fixture.transfers;
    let (reader, mut writer) = tokio::io::duplex(1);
    let permit = transfers.acquire().await?;
    let mut body = streaming_blob_response(StatusCode::OK, reader, permit, None)
        .into_body()
        .into_data_stream();
    // The first byte proves the task started. The next read waits until the client disconnects.
    writer.write_all(b"a").await?;
    assert_eq!(
        body.next().await.transpose()?,
        Some(Bytes::from_static(b"a"))
    );
    drop(body);

    tokio::time::sleep(Duration::from_millis(1)).await;
    assert!(writer.write_all(b"x").await.is_err());
    assert!(matches!(transfers.acquire().now_or_never(), Some(Ok(_))));
    Ok(())
}

#[tokio::test]
async fn a_download_that_breaks_off_is_logged_once_with_its_cause() -> anyhow::Result<()> {
    use std::io::{Error, ErrorKind, Read as _};

    // With a single subscriber, a parallel test that logs first can disable the log line.
    let _second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::new());
    let fixture = local_files()?;
    for (kind, level) in [
        (ErrorKind::InvalidData, "ERROR"),
        (ErrorKind::ConnectionReset, "WARN"),
    ] {
        let (mut logs, writer) = std::io::pipe()?;
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(Arc::new(writer))
            .finish();
        let logging = tracing::subscriber::set_default(subscriber);
        let cause = anyhow::anyhow!("disk 7 offline").context("block 2");
        let reader = tokio_util::io::StreamReader::new(futures_util::stream::iter([
            Ok(Bytes::from_static(b"block 1")),
            Err(Error::new(kind, cause)),
        ]));
        let permit = fixture.transfers.acquire().await?;
        let resp = streaming_blob_response(StatusCode::OK, reader, permit, None);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await;
        assert!(body.is_err());
        drop(logging);
        let mut logged = String::new();
        logs.read_to_string(&mut logged)?;
        assert_eq!(
            logged.matches("block 2: disk 7 offline").count(),
            1,
            "{logged}"
        );
        assert!(logged.contains(level), "{logged}");
    }
    Ok(())
}

#[tokio::test]
async fn read_sniff_prefix_preserves_exact_stream_bytes_for_all_lengths() -> anyhow::Result<()> {
    for payload in [
        Vec::new(),
        b"short".to_vec(),
        b"0123456789abcdef".to_vec(),
        b"%PDF-1.7\nfull payload longer than sixteen bytes!".to_vec(),
    ] {
        let mut reader = Cursor::new(payload.clone());
        let prefix = read_sniff_prefix(&mut reader).await?;
        assert_eq!(prefix.len(), payload.len().min(16));
        let mut combined = Cursor::new(prefix).chain(reader);
        let mut reconstructed = Vec::new();
        combined.read_to_end(&mut reconstructed).await?;
        assert_eq!(reconstructed, payload);
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn a_file_without_a_known_size_gives_its_start_and_each_range() -> anyhow::Result<()> {
    use anyhow::Context as _;
    use myctx_blobs::LocalPlaintextBlobStore;
    use myctx_test_basics::TestTempDir;

    let root = TestTempDir::uncreated("preview-ranges");
    let store = Arc::new(LocalPlaintextBlobStore::open(root.path().to_path_buf())?);
    let payload = b"%PDF-1.7 example content for a range";
    let put = store
        .put(Box::pin(Cursor::new(payload.to_vec())), 4096)
        .await?;
    // A legacy row without a persisted size must fall back to the blob store.
    let [file] = stored_files(store, [(&put, None)]).await?;
    let blob = ManagedBlob::of(&file);
    let total = file.total_size().await?.context("missing file")?;
    assert_eq!(file.read_start(total, 4).await?, b"%PDF");
    let fixture = local_files()?;
    for (range, expected) in [
        (None, &payload[..]),
        (Some("bytes=0-17"), &payload[..18]),
        (Some("bytes=0-1"), &payload[..2]),
        (Some("bytes=5-20"), &payload[5..21]),
    ] {
        let mut headers = HeaderMap::new();
        if let Some(value) = range {
            headers.insert(header::RANGE, HeaderValue::from_static(value));
        }
        let resp = blob
            .serve(
                blob.request(&fixture.transfers, &headers, false, true)
                    .await?,
                |_, len, prefix| {
                    assert_eq!(prefix, Some(&payload[..16]));
                    assert_eq!(len, expected.len() as u64);
                },
            )
            .await?
            .context("missing file")?;
        assert_eq!(
            axum::body::to_bytes(resp.into_body(), 4096).await?.as_ref(),
            expected
        );
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn only_head_with_a_known_size_can_skip_a_busy_transfer_queue() -> anyhow::Result<()> {
    let fixture = local_files()?;
    let transfers = &fixture.transfers;
    let put = fixture
        .blobs
        .put(Box::pin(Cursor::new(vec![1u8; 32])), 128)
        .await?;
    let headers = HeaderMap::new();
    let sizes = [(&put, Some(32)), (&put, None)];
    let [known, legacy] = stored_files(fixture.blobs.clone(), sizes).await?;
    tokio::time::pause();
    let held = transfers.acquire().await?;
    let (known, legacy) = (ManagedBlob::of(&known), ManagedBlob::of(&legacy));
    let request = known.request(transfers, &headers, true, false).await?;
    let response = known
        .serve(request, |_, len, _| assert_eq!(len, 32))
        .await?;
    assert_eq!(response.map(|r| r.status()), Some(StatusCode::OK));
    for (target, head) in [(&legacy, true), (&known, false)] {
        assert!(matches!(
            target.request(transfers, &headers, head, false).await,
            Err(TransferError::Unavailable(_))
        ));
    }
    drop(held);
    let request = legacy.request(transfers, &headers, true, false).await?;
    assert!(transfers.acquire().await.is_err());
    drop(request);
    drop(transfers.acquire().await?);
    Ok(())
}
