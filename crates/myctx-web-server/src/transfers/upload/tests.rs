use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use axum::body::Body;
use axum::extract::multipart::MultipartRejection;
use axum::extract::{Multipart, State};
use axum::http::{Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use myctx_blobs::BlobStore;
use myctx_database::db::DbPools;
use myctx_database::{Caller, Database, ServiceError};
use myctx_sealing::Keys;
use myctx_transfers::FileStore;
use myctx_transfers::options::FileOptions;
use myctx_types::{AUDIT_ACTOR_UI, BlobRef, EffectiveScopes, Sha256Hex};
use tokio::io::AsyncReadExt as _;
use tokio_util::io::ReaderStream;
use uuid::Uuid;

use super::*;
use crate::error::HttpError as _;
use crate::http::api_json;
use crate::test_support::test_file_options;
use crate::transfers::form::{MAX_DESCRIPTION_BYTES, map_multipart_rejection};

fn somewhere() -> UploadPlace {
    UploadPlace::New {
        space: None,
        prefix: RecordPrefix::default(),
        sensitive: false,
        attach_to: None,
        details: Default::default(),
    }
}

#[test]
fn single_shot_body_limit_and_query_parsing() -> anyhow::Result<()> {
    assert_eq!(single_shot_body_limit(1024), 1024 + 256 * 1024);
    assert_eq!(single_shot_body_limit(0), 256 * 1024);
    assert_eq!(single_shot_body_limit(u64::MAX), usize::MAX);

    let place = parse_single_shot_place(SingleShotUploadQuery::default())?;
    assert!(place.attach_to.is_none() && place.replace.is_none() && place.space.is_none());
    // Without a prefix the file gets that of its document. An empty one is a choice.
    assert_eq!(place.prefix, None);

    let target = RecordUuid::now_v7();
    let place = parse_single_shot_place(SingleShotUploadQuery {
        space: Some(" Family ".into()),
        prefix: Some("  ".into()),
        attach_to: Some(format!("  {target}  ")),
        sensitive: true,
        ..Default::default()
    })?;
    assert_eq!(place.space.as_ref().map(SpaceName::as_str), Some("family"));
    assert_eq!(place.prefix, Some(RecordPrefix::default()));
    assert_eq!(place.attach_to, Some(target));
    assert_eq!(place.sensitive, Some(true));

    ["", "   ", "not-a-uuid", &Uuid::nil().to_string()]
        .into_iter()
        .try_for_each(|bad| {
            let Err(err) = parse_single_shot_place(SingleShotUploadQuery {
                replace_file_id: Some(bad.to_string()),
                expected_revision: Some(1),
                ..Default::default()
            }) else {
                anyhow::bail!("invalid replace_file_id `{bad}` must fail");
            };
            assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);
            anyhow::Ok(())
        })?;

    // Unknown query parameter rejected by deny_unknown_fields.
    let unknown_res: Result<SingleShotUploadQuery, _> =
        serde_json::from_str(r#"{"replace_file_id":null,"extra":"nope"}"#);
    assert!(unknown_res.is_err());

    Ok(())
}

#[tokio::test]
async fn console_forms_apply_the_configured_mime_policy() -> anyhow::Result<()> {
    use axum::body::to_bytes;
    use myctx_blobs::LocalPlaintextBlobStore;
    use myctx_test_basics::TestTempDir;

    let dir = TestTempDir::new("console-mime")?;
    let store = Arc::new(LocalPlaintextBlobStore::open(dir.path().to_path_buf())?);
    let router = |strict| -> anyhow::Result<_> {
        Ok(single_shot_test_router(SingleShotTestHarness {
            transfers: transfers_to(store.clone(), 1024, strict)?,
            captured: None,
        }))
    };
    let strict = router(true)?;
    let ordinary = router(false)?;
    let send = async |app: &axum::Router, name: &str, declared: Option<&str>, data: &[u8]| {
        let body = build_multipart_body("mime", &[("file", Some(name), declared, data)]);
        post_multipart(app, "multipart/form-data; boundary=mime", Body::from(body)).await
    };
    let pdf = &b"%PDF-1.4\n1 0 obj\n"[..];
    let png = &b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0d"[..];
    let plain = &b"hello plain text attachment"[..];
    for name in ["", "   ", "../..", "..."] {
        let response = send(&ordinary, name, None, pdf).await?;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{name}");
    }
    for (app, name, declared, data, filename, mime) in [
        (
            &ordinary,
            "../../evil.html",
            Some("application/octet-stream"),
            pdf,
            "evil.html.pdf",
            "application/pdf",
        ),
        (
            &ordinary,
            "notes.txt",
            Some("text/plain"),
            plain,
            "notes.txt",
            "text/plain",
        ),
        (
            &strict,
            "scan.pdf",
            Some("application/pdf"),
            pdf,
            "scan.pdf",
            "application/pdf",
        ),
        (&strict, "photo.png", None, png, "photo.png", "image/png"),
    ] {
        let response = send(app, name, declared, data).await?;
        assert_eq!(response.status(), StatusCode::CREATED, "{name}");
        let result: serde_json::Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 4096).await?)?;
        assert_eq!(result["filename"], filename);
        assert_eq!(result["mime_type"], mime);
    }
    for (name, declared, data) in [
        ("notes.txt", "text/plain", plain),
        ("fake.pdf", "application/pdf", plain),
        ("mismatch.png", "image/png", pdf),
    ] {
        let response = send(&strict, name, Some(declared), data).await?;
        assert_eq!(
            response.status(),
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "{name}"
        );
    }
    Ok(())
}

type MultipartPartSpec<'a> = (&'a str, Option<&'a str>, Option<&'a str>, &'a [u8]);

fn build_multipart_body(boundary: &str, parts: &[MultipartPartSpec<'_>]) -> Vec<u8> {
    let mut out = Vec::new();
    parts
        .iter()
        .for_each(|(name, filename, content_type, data)| {
            out.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
            match filename {
                Some(fname) => out.extend_from_slice(
                    format!(
                        "Content-Disposition: form-data; name=\"{name}\"; filename=\"{fname}\"\r\n"
                    )
                    .as_bytes(),
                ),
                None => out.extend_from_slice(
                    format!("Content-Disposition: form-data; name=\"{name}\"\r\n").as_bytes(),
                ),
            }
            if let Some(ct) = content_type {
                out.extend_from_slice(format!("Content-Type: {ct}\r\n").as_bytes());
            }
            out.extend_from_slice(b"\r\n");
            out.extend_from_slice(data);
            out.extend_from_slice(b"\r\n");
        });
    out.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    out
}

#[derive(Clone)]
struct SingleShotTestHarness {
    transfers: Arc<FileTransfers>,
    captured: Option<Arc<tokio::sync::Mutex<Option<ParsedSingleShotUpload>>>>,
}

/// Without quotas, nothing asks the database before a file is published.
fn transfers_to(
    store: Arc<dyn BlobStore>,
    max_blob_bytes: u64,
    strict: bool,
) -> anyhow::Result<Arc<FileTransfers>> {
    // Fail quickly when the test tries to publish without a database.
    let pool = sqlx::postgres::PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(200))
        .connect_lazy("postgres://myctx_runtime:pw@127.0.0.1:1/context")?;
    let pools = DbPools::from_pools(
        pool.clone(),
        pool,
        Duration::from_secs(5),
        Duration::from_secs(30),
    );
    let options = FileOptions {
        max_blob_bytes,
        multipart_strict_mime_allowlist: strict,
        // A test can keep a file while it sends the next one.
        max_concurrent_transfers: 2,
        ..test_file_options()
    };
    Ok(Arc::new(FileTransfers::new(
        Arc::new(options),
        Database::new(pools.clone(), Keys::default(), 3),
        pools,
        Keys::default(),
        FileStore::new(store),
    )))
}

fn somebody() -> anyhow::Result<Caller> {
    #[expect(clippy::disallowed_methods, reason = "a caller of the test")]
    Ok(Caller::new(
        myctx_types::UserId::from_non_nil(Uuid::now_v7())?,
        EffectiveScopes::console_full(),
        AUDIT_ACTOR_UI,
    ))
}

fn single_shot_test_router(harness: SingleShotTestHarness) -> axum::Router {
    use axum::Router;
    use axum::extract::DefaultBodyLimit;
    use axum::routing::post;

    async fn upload_handler(
        State(st): State<SingleShotTestHarness>,
        multipart: Result<Multipart, MultipartRejection>,
    ) -> Response {
        let multipart = match multipart {
            Ok(mp) => mp,
            Err(rej) => {
                let maximum = st.transfers.options().max_blob_bytes;
                return console_multipart_err(map_multipart_rejection(rej, maximum));
            }
        };
        let parsed = async {
            let caller = somebody().map_err(TransferError::Internal)?;
            let incoming = st.transfers.begin_upload(&caller, &somewhere()).await?;
            parse_and_stage_single_shot_multipart(&st.transfers, incoming, somewhere(), multipart)
                .await
        };
        match parsed.await {
            Ok(parsed) => {
                if let Some(slot) = &st.captured {
                    *slot.lock().await = Some(parsed);
                    return StatusCode::CREATED.into_response();
                }
                let staged = parsed.file.staged();
                let (blob_ref_uri, sha256, size_bytes) = (
                    staged.blob_ref().to_uri(),
                    staged.sha256_hex(),
                    staged.size_bytes(),
                );
                api_json(
                    StatusCode::CREATED,
                    &serde_json::json!({
                        "filename": parsed.file.filename(),
                        "mime_type": parsed.file.mime_type(),
                        "description": parsed.description.as_ref().expose(),
                        "reason": parsed.reason,
                        "uri": blob_ref_uri,
                        "sha256": sha256,
                        "size_bytes": size_bytes,
                    }),
                )
            }
            Err(err) => console_multipart_err(err),
        }
    }

    let limit = single_shot_body_limit(harness.transfers.options().max_blob_bytes);
    Router::new()
        .route("/upload", post(upload_handler))
        .layer(DefaultBodyLimit::max(limit))
        .with_state(harness)
}

async fn post_multipart(
    app: &axum::Router,
    content_type: &str,
    body: Body,
) -> anyhow::Result<Response> {
    use tower::ServiceExt as _;

    Ok(app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method(Method::POST)
                .uri("/upload")
                .header(header::CONTENT_TYPE, content_type)
                .body(body)?,
        )
        .await?)
}

#[tokio::test]
async fn a_form_says_what_is_too_large() -> anyhow::Result<()> {
    use axum::body::to_bytes;
    use myctx_blobs::LocalPlaintextBlobStore;
    use myctx_test_basics::TestTempDir;

    let dir = TestTempDir::new("console-too-large")?;
    let blobs = Arc::new(LocalPlaintextBlobStore::open(dir.path().to_path_buf())?);
    let app = single_shot_test_router(SingleShotTestHarness {
        transfers: transfers_to(blobs, 256, false)?,
        captured: None,
    });
    let boundary = "----too-large";
    let content_type = format!("multipart/form-data; boundary={boundary}");
    let long_text = vec![b'x'; MAX_DESCRIPTION_BYTES + 1];
    let description = build_multipart_body(boundary, &[("description", None, None, &long_text)]);
    let file = ("file", Some("notes.txt"), None, &[b'x'; 257][..]);
    let file = build_multipart_body(boundary, &[file]);
    let before_the_form = [vec![b'P'; single_shot_body_limit(256) + 1024], file.clone()].concat();
    for (what, body, reason) in [
        ("description", description, "Field `description` exceeds"),
        ("file", file, "File exceeds maximum allowed size of 256"),
        (
            "before the form",
            before_the_form,
            "File exceeds maximum allowed size of 256",
        ),
    ] {
        let resp = post_multipart(&app, &content_type, Body::from(body)).await?;
        let shown = to_bytes(resp.into_body(), 4096).await?;
        let shown = String::from_utf8_lossy(&shown);
        assert!(shown.contains(reason), "{what}: {shown}");
    }
    Ok(())
}

#[tokio::test]
async fn single_shot_multipart_hygiene_limits_and_fragmented_prefix_replay() -> anyhow::Result<()> {
    use axum::body::to_bytes;
    use myctx_blobs::LocalPlaintextBlobStore;
    use myctx_test_basics::TestTempDir;
    use tokio::io::AsyncWriteExt as _;

    let tmp_dir = TestTempDir::new("console-ss")?;
    let blobs: Arc<dyn BlobStore> =
        Arc::new(LocalPlaintextBlobStore::open(tmp_dir.path().to_path_buf())?);
    let max_bytes: u64 = 256;
    let app = single_shot_test_router(SingleShotTestHarness {
        transfers: transfers_to(blobs.clone(), max_bytes, false)?,
        captured: None,
    });

    let boundary = "----lc-test-boundary";
    let ct = format!("multipart/form-data; boundary={boundary}");

    // 1. Fragmented 2-byte chunks across the 12-byte sniffing boundary replay prefix exactly once.
    let pdf_bytes = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n".to_vec();
    let valid_body = build_multipart_body(
        boundary,
        &[
            ("description", None, None, b"  Passport scan  "),
            (
                "file",
                Some("passport.html"),
                Some("application/octet-stream"),
                &pdf_bytes,
            ),
            ("reason", None, None, b"  Upload from console  "),
        ],
    );
    let (mut writer, reader) = tokio::io::duplex(64);
    let body_clone = valid_body.clone();
    tokio::spawn(async move {
        for chunk in body_clone.chunks(2) {
            if writer.write_all(chunk).await.is_err() {
                break;
            }
        }
    });
    let frag_resp = post_multipart(
        &app,
        &ct,
        Body::from_stream(ReaderStream::with_capacity(reader, 2)),
    )
    .await?;
    assert_eq!(frag_resp.status(), StatusCode::CREATED);
    crate::http::assert_no_store_headers(frag_resp.headers());
    let frag_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(frag_resp.into_body(), 8192).await?)?;
    assert_eq!(frag_json["filename"], "passport.html.pdf");
    assert_eq!(frag_json["mime_type"], "application/pdf");
    assert_eq!(frag_json["description"], "Passport scan");
    assert_eq!(frag_json["reason"], "Upload from console");
    assert_eq!(frag_json["size_bytes"], pdf_bytes.len() as u64);

    let uri = frag_json["uri"]
        .as_str()
        .context("uri string must be present")?;
    let blob_ref = BlobRef::parse_uri(uri).context("valid blob ref")?;
    let sha256 = Sha256Hex::try_new(frag_json["sha256"].as_str().context("no sha256")?)?;
    let mut opened = blobs.open_range(&blob_ref, 0, None, None, &sha256).await?;
    let mut read_back = Vec::new();
    opened.reader.read_to_end(&mut read_back).await?;
    assert_eq!(read_back, pdf_bytes);

    // 2. Non-multipart Content-Type (MultipartRejection) returns 400 Console JSON error payload.
    let rej_resp = post_multipart(&app, "application/json", Body::from("{}")).await?;
    assert_eq!(rej_resp.status(), StatusCode::BAD_REQUEST);
    crate::http::assert_no_store_headers(rej_resp.headers());
    let rej_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(rej_resp.into_body(), 4096).await?)?;
    assert!(rej_json["error"]["message"].as_str().is_some());
    assert!(rej_json["error"]["code"].as_str().is_some());

    // 3. Stream overflow (max_bytes + 1 = 257 bytes, well under DefaultBodyLimit) -> 413.
    let mut over_file = b"%PDF-1.4\n".to_vec();
    over_file.resize((max_bytes + 1) as usize, b'A');
    let over_stream_body = build_multipart_body(
        boundary,
        &[("file", Some("big.pdf"), Some("application/pdf"), &over_file)],
    );
    let over_stream_resp = post_multipart(&app, &ct, Body::from(over_stream_body)).await?;
    assert_eq!(over_stream_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let over_stream_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(over_stream_resp.into_body(), 4096).await?)?;
    assert!(over_stream_json["error"]["message"].as_str().is_some());
    assert!(over_stream_json["error"]["code"].as_str().is_some());

    // 4. Bounded DefaultBodyLimit overflow (body > max_bytes + 256 KiB via framing/preamble) -> 413.
    let mut huge_framing = vec![b'P'; single_shot_body_limit(max_bytes) + 1024];
    huge_framing.extend_from_slice(b"\r\n");
    huge_framing.extend_from_slice(&valid_body);
    let over_limit_resp = post_multipart(&app, &ct, Body::from(huge_framing)).await?;
    assert_eq!(over_limit_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let over_limit_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(over_limit_resp.into_body(), 4096).await?)?;
    assert!(over_limit_json["error"]["message"].as_str().is_some());
    assert!(over_limit_json["error"]["code"].as_str().is_some());

    for text in ["length limit exceeded", "connection reset by peer"] {
        let head = valid_body[..valid_body.len() / 2].to_vec();
        let broken = futures_util::stream::iter(vec![
            Ok::<bytes::Bytes, std::io::Error>(bytes::Bytes::from(head)),
            Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, text)),
        ]);
        let resp = post_multipart(&app, &ct, Body::from_stream(broken)).await?;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{text}");
    }

    // 5. Strict field hygiene rejections (400 Bad Request, or 413 for oversized text fields).
    let oversize_text = vec![b'x'; MAX_DESCRIPTION_BYTES + 1];
    let long_reason = "界".repeat(501);
    let bad_cases: Vec<(&str, StatusCode, Vec<u8>)> = vec![
        (
            "0-byte file",
            StatusCode::BAD_REQUEST,
            build_multipart_body(boundary, &[("file", Some("empty.pdf"), None, b"")]),
        ),
        (
            "missing file field",
            StatusCode::BAD_REQUEST,
            build_multipart_body(boundary, &[("description", None, None, b"only desc")]),
        ),
        (
            "unknown field before file",
            StatusCode::BAD_REQUEST,
            build_multipart_body(
                boundary,
                &[
                    ("extra", None, None, b"nope"),
                    ("file", Some("a.pdf"), None, &pdf_bytes),
                ],
            ),
        ),
        (
            "unknown field after file",
            StatusCode::BAD_REQUEST,
            build_multipart_body(
                boundary,
                &[
                    ("file", Some("a.pdf"), None, &pdf_bytes),
                    ("extra", None, None, b"nope"),
                ],
            ),
        ),
        (
            "duplicate file",
            StatusCode::BAD_REQUEST,
            build_multipart_body(
                boundary,
                &[
                    ("file", Some("a.pdf"), None, &pdf_bytes),
                    ("file", Some("b.pdf"), None, &pdf_bytes),
                ],
            ),
        ),
        (
            "duplicate description",
            StatusCode::BAD_REQUEST,
            build_multipart_body(
                boundary,
                &[
                    ("description", None, None, b"one"),
                    ("description", None, None, b"two"),
                    ("file", Some("a.pdf"), None, &pdf_bytes),
                ],
            ),
        ),
        (
            "reason over character limit before file",
            StatusCode::BAD_REQUEST,
            build_multipart_body(
                boundary,
                &[
                    ("reason", None, None, long_reason.as_bytes()),
                    ("file", Some("a.pdf"), None, &pdf_bytes),
                ],
            ),
        ),
        (
            "multiline reason after file",
            StatusCode::BAD_REQUEST,
            build_multipart_body(
                boundary,
                &[
                    ("file", Some("a.pdf"), None, &pdf_bytes),
                    ("reason", None, None, b"bad\nreason"),
                ],
            ),
        ),
        (
            "duplicate reason",
            StatusCode::BAD_REQUEST,
            build_multipart_body(
                boundary,
                &[
                    ("reason", None, None, b"one"),
                    ("reason", None, None, b"two"),
                    ("file", Some("a.pdf"), None, &pdf_bytes),
                ],
            ),
        ),
        (
            "description > 4 KiB",
            StatusCode::PAYLOAD_TOO_LARGE,
            build_multipart_body(
                boundary,
                &[
                    ("description", None, None, &oversize_text),
                    ("file", Some("a.pdf"), None, &pdf_bytes),
                ],
            ),
        ),
        (
            "reason > 4 KiB",
            StatusCode::PAYLOAD_TOO_LARGE,
            build_multipart_body(
                boundary,
                &[
                    ("reason", None, None, &oversize_text),
                    ("file", Some("a.pdf"), None, &pdf_bytes),
                ],
            ),
        ),
        (
            "description as file upload",
            StatusCode::BAD_REQUEST,
            build_multipart_body(
                boundary,
                &[
                    ("description", Some("d.txt"), None, b"hello"),
                    ("file", Some("a.pdf"), None, &pdf_bytes),
                ],
            ),
        ),
        (
            "missing field name",
            StatusCode::BAD_REQUEST,
            build_multipart_body(
                boundary,
                &[
                    ("", None, None, b"bad"),
                    ("file", Some("a.pdf"), None, &pdf_bytes),
                ],
            ),
        ),
        (
            "> 4 fields",
            StatusCode::BAD_REQUEST,
            build_multipart_body(
                boundary,
                &[
                    ("description", None, None, b"a"),
                    ("reason", None, None, b"b"),
                    ("file", Some("a.pdf"), None, &pdf_bytes),
                    ("x1", None, None, b"1"),
                    ("x2", None, None, b"2"),
                ],
            ),
        ),
        (
            "missing filename on file field",
            StatusCode::BAD_REQUEST,
            build_multipart_body(boundary, &[("file", None, None, &pdf_bytes)]),
        ),
    ];

    for (label, expected_status, body) in bad_cases {
        let resp = post_multipart(&app, &ct, Body::from(body)).await?;
        assert_eq!(
            resp.status(),
            expected_status,
            "case `{label}` must return {expected_status}"
        );
        let json: serde_json::Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), 4096).await?)?;
        assert!(
            json["error"]["message"].as_str().is_some(),
            "case `{label}` must emit error.message"
        );
    }

    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn single_shot_encrypted_local_store() -> anyhow::Result<()> {
    use std::collections::BTreeMap;

    use myctx_blobs::StoreRegistry;
    use myctx_blobs::options::RecipientPolicy;
    use myctx_test_stores::TestLocalEncFixture;

    let fix =
        TestLocalEncFixture::open_new("console-enc", "local_enc", RecipientPolicy::PqRequired)
            .await?;
    let stores = BTreeMap::from([(fix.store_name.clone(), fix.store_options())]);
    let blobs: Arc<dyn BlobStore> =
        Arc::new(StoreRegistry::open(fix.store_name.clone(), stores).await?);

    let transfers = transfers_to(blobs.clone(), 1024 * 1024, true)?;
    let captured: Arc<tokio::sync::Mutex<Option<ParsedSingleShotUpload>>> =
        Arc::new(tokio::sync::Mutex::new(None));
    let app = single_shot_test_router(SingleShotTestHarness {
        transfers: transfers.clone(),
        captured: Some(captured.clone()),
    });

    let boundary = "----lc-enc-boundary";
    let ct = format!("multipart/form-data; boundary={boundary}");
    let secret_marker = b"TOP-SECRET-PASSPORT-PLAINTEXT-MARKER";
    let mut pdf_bytes = b"%PDF-1.4\n%".to_vec();
    pdf_bytes.extend_from_slice(secret_marker);
    pdf_bytes.extend_from_slice(b"\n%%EOF\n");

    // 1. Valid encrypted upload succeeds, writes ciphertext (never plaintext) to disk, and decrypts back identically.
    let body = build_multipart_body(
        boundary,
        &[
            (
                "file",
                Some("secret-doc.pdf"),
                Some("application/pdf"),
                &pdf_bytes,
            ),
            // After the file, as a program may send it.
            ("details", None, None, br#"{"title": "Passport"}"#),
        ],
    );
    let resp = post_multipart(&app, &ct, Body::from(body)).await?;
    assert_eq!(resp.status(), StatusCode::CREATED);

    let parsed = captured
        .lock()
        .await
        .take()
        .context("expected parsed encrypted upload")?;
    assert_eq!(parsed.reason, DEFAULT_SINGLE_SHOT_UPLOAD_REASON);
    assert_eq!(parsed.file.filename(), "secret-doc.pdf");
    let UploadPlace::New { details, .. } = &parsed.place else {
        anyhow::bail!("expected a new file");
    };
    let title = details.title.as_ref().map(|title| title.as_str());
    assert_eq!(title, Some("Passport"));
    assert_eq!(parsed.file.mime_type(), "application/pdf");

    let BlobRef::StoreV1 { store, blob_id } = parsed.file.staged().blob_ref() else {
        anyhow::bail!("expected an encrypted blob");
    };
    assert_eq!(store.as_str(), "local_enc");
    assert_eq!(parsed.file.staged().size_bytes(), pdf_bytes.len() as u64);
    let (blob_ref, blob_id) = (parsed.file.staged().blob_ref().clone(), *blob_id);
    let sha256 = parsed.file.staged().sha256_hex().clone();

    // Ciphertext on disk must NOT contain plaintext marker.
    let (hh, jj) = blob_id.shard_components();
    let disk_path = fix
        .root
        .join("blobs")
        .join(hh)
        .join(jj)
        .join(blob_id.to_string());
    let raw_on_disk = std::fs::read(&disk_path)?;
    assert!(
        !raw_on_disk
            .windows(secret_marker.len())
            .any(|w| w == secret_marker),
        "on-disk encrypted blob must never contain plaintext"
    );

    // Authenticated readback decrypts to exact original plaintext.
    let mut opened = blobs.open_range(&blob_ref, 0, None, None, &sha256).await?;
    let mut decrypted = Vec::new();
    opened.reader.read_to_end(&mut decrypted).await?;
    assert_eq!(decrypted, pdf_bytes);

    // 2. Reject bad metadata after staging and delete the uncommitted encrypted blob.
    for (name, value) in [
        ("unexpected", "boom"),
        ("reason", "bad\nreason"),
        ("details", r#"{"tags": "home"}"#),
        ("details", r#"{"colour": "red"}"#),
        ("details", r#"{"tags": ["bad\ntag"]}"#),
    ] {
        let bad_trailing = build_multipart_body(
            boundary,
            &[
                (
                    "file",
                    Some("orphan-check.pdf"),
                    Some("application/pdf"),
                    &pdf_bytes,
                ),
                (name, None, None, value.as_bytes()),
            ],
        );
        let bad_resp = post_multipart(&app, &ct, Body::from(bad_trailing)).await?;
        assert_eq!(bad_resp.status(), StatusCode::BAD_REQUEST);
    }

    // Only the 1 committed test blob from step 1 should exist under blobs/.
    let mut blob_files = 0usize;
    std::fs::read_dir(fix.root.join("blobs"))?
        .into_iter()
        .try_for_each(|hh| {
            let hh = hh?;
            if hh.file_type()?.is_dir() {
                std::fs::read_dir(hh.path())?
                    .into_iter()
                    .try_for_each(|jj| {
                        let jj = jj?;
                        if jj.file_type()?.is_dir() {
                            std::fs::read_dir(jj.path())?
                                .into_iter()
                                .try_for_each(|entry| {
                                    if entry?.file_type()?.is_file() {
                                        blob_files += 1;
                                    }
                                    anyhow::Ok(())
                                })?;
                        }
                        anyhow::Ok(())
                    })?;
            }
            anyhow::Ok(())
        })?;
    assert_eq!(
        blob_files, 1,
        "uncommitted encrypted blob must be cleaned up"
    );

    // 3. Failed `publish` (e.g. lost PG commit ACK or DB error) MUST NOT
    //    delete the staged `StoreV1` ciphertext blob.
    let commit_err_body = build_multipart_body(
        boundary,
        &[(
            "file",
            Some("commit-ack-loss.pdf"),
            Some("application/pdf"),
            &pdf_bytes,
        )],
    );
    let commit_stage_resp = post_multipart(&app, &ct, Body::from(commit_err_body)).await?;
    assert_eq!(commit_stage_resp.status(), StatusCode::CREATED);

    let parsed_for_commit_err = captured
        .lock()
        .await
        .take()
        .context("expected staged encrypted upload for commit-error test")?;
    let commit_err_blob_ref = parsed_for_commit_err.file.staged().blob_ref().clone();
    let commit_err_sha256 = parsed_for_commit_err.file.staged().sha256_hex().clone();

    // The database cannot be reached.
    let ParsedSingleShotUpload {
        description,
        place,
        file,
        ..
    } = parsed_for_commit_err;
    let commit_err = transfers
        .publish(&somebody()?, place, description, file)
        .await;
    assert!(
        commit_err.is_err(),
        "commit against unreachable pool must fail"
    );

    // The StoreV1 ciphertext MUST remain intact and decryptable after a commit error.
    let mut preserved_opened = blobs
        .open_range(&commit_err_blob_ref, 0, None, None, &commit_err_sha256)
        .await
        .context("StoreV1 blob must NOT be deleted when publish fails")?;
    let mut preserved_plaintext = Vec::new();
    preserved_opened
        .reader
        .read_to_end(&mut preserved_plaintext)
        .await?;
    assert_eq!(preserved_plaintext, pdf_bytes);

    Ok(())
}

#[tokio::test]
async fn single_shot_streaming_pump_aborts_immediately_when_blob_store_fails() -> anyhow::Result<()>
{
    use std::pin::Pin;

    use axum::body::to_bytes;
    use myctx_blobs::BlobRangeStream;
    use myctx_types::{BlobError, BlobPutResult};
    use tokio::io::{AsyncRead, AsyncWriteExt as _};

    struct FailAfterPrefixBlobStore {
        read_before_fail: bool,
    }

    impl BlobStore for FailAfterPrefixBlobStore {
        fn put<'a>(
            &'a self,
            mut reader: Pin<Box<dyn AsyncRead + Send + 'a>>,
            _max_bytes: u64,
        ) -> Pin<Box<dyn std::future::Future<Output = Result<BlobPutResult, BlobError>> + Send + 'a>>
        {
            let read_before_fail = self.read_before_fail;
            Box::pin(async move {
                if read_before_fail {
                    let mut buf = [0u8; 64];
                    reader
                        .read(&mut buf)
                        .await
                        .map_err(|err| BlobError::Internal(err.into()))?;
                }
                drop(reader);
                Err(BlobError::Internal(anyhow::anyhow!(
                    "simulated storage write failure (ENOSPC)"
                )))
            })
        }

        fn open_range(
            &self,
            _blob_ref: &BlobRef,
            _offset: u64,
            _length: Option<u64>,
            _expected_size: Option<u64>,
            _expected_sha256: &Sha256Hex,
        ) -> Pin<
            Box<dyn std::future::Future<Output = Result<BlobRangeStream, BlobError>> + Send + '_>,
        > {
            Box::pin(async { Err(BlobError::NotFound("noop".into())) })
        }

        fn delete(
            &self,
            _blob_ref: &BlobRef,
        ) -> Pin<Box<dyn std::future::Future<Output = Result<bool, BlobError>> + Send + '_>>
        {
            Box::pin(async { Ok(false) })
        }

        fn size(
            &self,
            _blob_ref: &BlobRef,
        ) -> Pin<Box<dyn std::future::Future<Output = Result<Option<u64>, BlobError>> + Send + '_>>
        {
            Box::pin(async { Ok(None) })
        }
    }

    let boundary = "----lc-stalled-boundary";
    let ct = format!("multipart/form-data; boundary={boundary}");
    // Headers + 24 bytes of PDF data, WITHOUT closing boundary so `field.chunk()` stalls forever.
    let initial_part = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"stalled.pdf\"\r\nContent-Type: application/pdf\r\n\r\n%PDF-1.4\n1 0 obj\n<< >>\n"
    );

    for read_before_fail in [false, true] {
        let store = Arc::new(FailAfterPrefixBlobStore { read_before_fail });
        let app = single_shot_test_router(SingleShotTestHarness {
            transfers: transfers_to(store, 1024 * 1024, false)?,
            captured: None,
        });

        let (mut writer, reader) = tokio::io::duplex(1024);
        writer.write_all(initial_part.as_bytes()).await?;
        // Keep `writer` alive so the body stream never reaches EOF while awaiting the handler.
        let _keep_stream_open = writer;

        let resp = tokio::time::timeout(
            Duration::from_secs(2),
            post_multipart(
                &app,
                &ct,
                Body::from_stream(ReaderStream::with_capacity(reader, 64)),
            ),
        )
        .await
        .context(
            "streaming pump must stop immediately when blob store fails instead of hanging",
        )??;
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let err_json: serde_json::Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), 4096).await?)?;
        assert!(err_json["error"]["message"].as_str().is_some());
    }

    Ok(())
}

#[tokio::test]
async fn single_shot_error_payload_contracts() -> anyhow::Result<()> {
    use axum::body::to_bytes;

    // Error responses match parseMultipartErrorPayload (`error.message` + `error.code`)
    // and carry strict security headers (plus Retry-After on 503).
    for (err, expected_status) in [
        (
            TransferError::Invalid("bad field".into()),
            StatusCode::BAD_REQUEST,
        ),
        (
            ServiceError::NotAllowed("no write".into()).into(),
            StatusCode::FORBIDDEN,
        ),
        (
            TransferError::NotFound("no document".into()),
            StatusCode::NOT_FOUND,
        ),
        (
            TransferError::Conflict("replace gone".into()),
            StatusCode::CONFLICT,
        ),
        (
            TransferError::TooLarge("too big".into()),
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
        (
            TransferError::WrongFileType("bad mime".into()),
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
        ),
        (
            TransferError::Unavailable("busy".into()),
            StatusCode::SERVICE_UNAVAILABLE,
        ),
    ] {
        let err_resp = console_multipart_err(err);
        assert_eq!(err_resp.status(), expected_status);
        crate::http::assert_no_store_headers(err_resp.headers());
        if expected_status == StatusCode::SERVICE_UNAVAILABLE {
            assert_eq!(
                err_resp
                    .headers()
                    .get(header::RETRY_AFTER)
                    .and_then(|v| v.to_str().ok()),
                Some("5")
            );
        }
        let err_json: serde_json::Value =
            serde_json::from_slice(&to_bytes(err_resp.into_body(), 4096).await?)?;
        assert!(err_json["error"]["message"].as_str().is_some());
        assert!(err_json["error"]["code"].as_str().is_some());
    }

    Ok(())
}

#[tokio::test]
async fn single_shot_upload_timeout_returns_console_json_error_envelope() -> anyhow::Result<()> {
    use axum::body::{Body, to_bytes};
    use axum::routing::post;
    use axum::{Router, middleware};
    use tower::ServiceExt as _;

    use crate::http::assert_no_store_headers;

    async fn slow_upload_handler() -> Response {
        tokio::time::sleep(Duration::from_secs(5)).await;
        StatusCode::CREATED.into_response()
    }

    async fn fast_upload_handler() -> Response {
        api_json(StatusCode::CREATED, &serde_json::json!({ "ok": true }))
    }

    let app = Router::new()
        .route("/slow", post(slow_upload_handler))
        .route("/fast", post(fast_upload_handler))
        .layer(middleware::from_fn_with_state(
            Duration::from_millis(25),
            single_shot_timeout_middleware,
        ));

    let timeout_resp = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method(axum::http::Method::POST)
                .uri("/slow")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(timeout_resp.status(), StatusCode::REQUEST_TIMEOUT);
    assert_no_store_headers(timeout_resp.headers());
    assert!(
        timeout_resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.starts_with("application/json"))
    );

    let body_bytes = to_bytes(timeout_resp.into_body(), 4096).await?;
    let json: serde_json::Value = serde_json::from_slice(&body_bytes)?;
    assert_eq!(json["code"], "request_timeout");
    assert_eq!(json["error"]["code"], "request_timeout");
    assert!(
        json["error"]["message"]
            .as_str()
            .is_some_and(|m| !m.is_empty()),
        "408 JSON envelope must include non-empty error.message"
    );

    let fast_resp = app
        .oneshot(
            axum::http::Request::builder()
                .method(axum::http::Method::POST)
                .uri("/fast")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(fast_resp.status(), StatusCode::CREATED);

    Ok(())
}
