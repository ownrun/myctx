use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use axum::body::Body;
use axum::extract::multipart::MultipartRejection;
use axum::extract::{Multipart, State};
use axum::http::{Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use myctx_blobs::BlobStore;
use myctx_blobs::registry::StoreRegistry;
use myctx_core::audit::AUDIT_ACTOR_UI;
use myctx_core::db::{DbPools, TxContext};
use myctx_core::error::AppError;
use myctx_core::types::BlobRef;
use myctx_core::validated::EffectiveScopes;
use myctx_files::StagedUpload;
use myctx_files::security::resolve_and_enforce_upload_policy;
use tokio::io::AsyncReadExt as _;
use tokio_util::io::ReaderStream;
use uuid::Uuid;

use super::*;
use crate::error::HttpError as _;
use crate::files::form::{MAX_DESCRIPTION_BYTES, map_multipart_rejection};
use crate::http::api_json;

#[test]
fn single_shot_body_limit_and_query_parsing() -> anyhow::Result<()> {
    assert_eq!(single_shot_body_limit(1024), 1024 + 256 * 1024);
    assert_eq!(single_shot_body_limit(0), 256 * 1024);
    assert_eq!(single_shot_body_limit(u64::MAX), usize::MAX);

    let empty_q = SingleShotUploadQuery::default();
    assert_eq!(parse_single_shot_replace_file_id(&empty_q)?, None);

    let target = FileUuid::now_v7();
    let valid_q = SingleShotUploadQuery {
        is_secret: false,
        replace_file_id: Some(format!("  {target}  ")),
    };
    assert_eq!(parse_single_shot_replace_file_id(&valid_q)?, Some(target));

    ["", "   ", "not-a-uuid", &Uuid::nil().to_string()]
        .into_iter()
        .try_for_each(|bad| {
            let Err(err) = parse_single_shot_replace_file_id(&SingleShotUploadQuery {
                is_secret: false,
                replace_file_id: Some(bad.to_string()),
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

#[test]
fn single_shot_mime_and_filename_policy_matches_multipart_contract() -> anyhow::Result<()> {
    let pdf_prefix = b"%PDF-1.4\n1 0 obj\n";
    let png_prefix: &[u8] = &[
        0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D,
    ];
    let text_prefix = b"hello plain text attachment";

    // Empty / traversal-only filenames fail closed with 400.
    ["", "   ", "../..", "..."]
        .into_iter()
        .try_for_each(|bad| {
            let Err(err) = resolve_and_enforce_upload_policy(bad, None, pdf_prefix, false) else {
                anyhow::bail!("bad filename `{bad}` must fail");
            };
            assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);
            anyhow::Ok(())
        })?;

    // Non-strict mode: upgrades octet-stream PDF and enforces safe extension.
    let (name, mime) = resolve_and_enforce_upload_policy(
        "../../evil.html",
        Some("application/octet-stream"),
        pdf_prefix,
        false,
    )?;
    assert_eq!(mime, "application/pdf");
    assert_eq!(name, "evil.html.pdf");

    // Non-strict mode: allows text/plain and arbitrary valid MIME types.
    let (txt_name, txt_mime) =
        resolve_and_enforce_upload_policy("notes.txt", Some("text/plain"), text_prefix, false)?;
    assert_eq!(txt_name, "notes.txt");
    assert_eq!(txt_mime, "text/plain");

    // Malformed declared MIME fails with 400.
    let Err(bad_mime) =
        resolve_and_enforce_upload_policy("notes.txt", Some("not a mime"), text_prefix, false)
    else {
        anyhow::bail!("malformed MIME must fail");
    };
    assert_eq!(bad_mime.status_code(), StatusCode::BAD_REQUEST);

    // Strict mode: accepts real PDF / PNG when sniffed matches resolved.
    let (strict_pdf_name, strict_pdf_mime) =
        resolve_and_enforce_upload_policy("scan.pdf", Some("application/pdf"), pdf_prefix, true)?;
    assert_eq!(strict_pdf_name, "scan.pdf");
    assert_eq!(strict_pdf_mime, "application/pdf");

    let (strict_png_name, strict_png_mime) =
        resolve_and_enforce_upload_policy("photo.png", None, png_prefix, true)?;
    assert_eq!(strict_png_name, "photo.png");
    assert_eq!(strict_png_mime, "image/png");

    // Strict mode: rejects text/plain, spoofed PDF header, and declared/sniffed mismatch with 415.
    [
        ("notes.txt", Some("text/plain"), text_prefix.as_slice()),
        ("fake.pdf", Some("application/pdf"), text_prefix.as_slice()),
        ("mismatch.png", Some("image/png"), pdf_prefix.as_slice()),
    ]
    .into_iter()
    .try_for_each(|(raw_name, declared, bytes)| {
        let Err(err) = resolve_and_enforce_upload_policy(raw_name, declared, bytes, true) else {
            anyhow::bail!("strict MIME mismatch `{raw_name}` must fail");
        };
        assert_eq!(err.status_code(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
        anyhow::Ok(())
    })?;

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
    blobs: Arc<dyn BlobStore>,
    registry: Option<Arc<StoreRegistry>>,
    max_bytes: u64,
    strict_mime: bool,
    captured: Option<Arc<tokio::sync::Mutex<Option<ParsedSingleShotUpload>>>>,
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
                return console_multipart_err(map_multipart_rejection(rej, st.max_bytes));
            }
        };
        match parse_and_stage_single_shot_multipart(
            st.blobs.as_ref(),
            st.registry.as_deref(),
            st.strict_mime,
            multipart,
            Default::default(),
            st.max_bytes,
        )
        .await
        {
            Ok(parsed) => {
                if let Some(slot) = &st.captured {
                    *slot.lock().await = Some(parsed);
                    return StatusCode::CREATED.into_response();
                }
                let (blob_ref_uri, sha256, size_bytes) = match parsed.staged {
                    StagedUpload::Blob {
                        blob_ref,
                        sha256_hex,
                        size_bytes,
                    } => (blob_ref.to_uri(), sha256_hex, size_bytes),
                    StagedUpload::Inline { .. } => {
                        return console_multipart_err(AppError::Internal(anyhow::anyhow!(
                            "single-shot upload must never stage inline"
                        )));
                    }
                };
                api_json(
                    StatusCode::CREATED,
                    &serde_json::json!({
                        "filename": parsed.filename,
                        "mime_type": parsed.mime_type,
                        "description": parsed.description,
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

    let limit = single_shot_body_limit(harness.max_bytes);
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
async fn single_shot_multipart_hygiene_limits_and_fragmented_prefix_replay() -> anyhow::Result<()> {
    use axum::body::to_bytes;
    use myctx_blobs::LocalPlaintextBlobStore;
    use myctx_blobs::test_helpers::TestTempDir;
    use tokio::io::AsyncWriteExt as _;

    let tmp_dir = TestTempDir::new("console-ss")?;
    let blobs: Arc<dyn BlobStore> =
        Arc::new(LocalPlaintextBlobStore::open(tmp_dir.path().to_path_buf())?);
    let max_bytes: u64 = 256;
    let app = single_shot_test_router(SingleShotTestHarness {
        blobs: blobs.clone(),
        registry: None,
        max_bytes,
        strict_mime: false,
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
    let mut opened = blobs.open_range(&blob_ref, 0, None, None, None).await?;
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
async fn single_shot_encrypted_local_store_write_lock_and_inline_bypass() -> anyhow::Result<()> {
    use std::collections::BTreeMap;

    use myctx_blobs::test_helpers::TestLocalEncFixture;
    use myctx_blobs::{LocalEncryptedBlobStore, MAINTENANCE_LOCK_FILE, StoreRegistry};
    use myctx_core::config::{Config, RecipientPolicy};

    let fix =
        TestLocalEncFixture::open_new("console-enc", "local_enc", RecipientPolicy::PqRequired)
            .await?;
    let files_toml = format!(
        "[files]\n\
         default_store = \"local_enc\"\n\
         inline_threshold_bytes = 65536\n\
         max_blob_bytes = 1048576\n\
         multipart_strict_mime_allowlist = true\n\n\
         {}",
        fix.toml_block()
    );
    let files_cfg = Config::from_toml_files_only(&files_toml)?;
    assert_eq!(files_cfg.inline_threshold_bytes, 65_536);

    let store = Arc::new(
        LocalEncryptedBlobStore::open(
            fix.store_name.clone(),
            fix.config.clone(),
            &files_cfg,
            &fix.identities_raw,
        )
        .await?,
    );
    let mut local_enc_map = BTreeMap::new();
    local_enc_map.insert(fix.store_name.clone(), store);
    let registry = Arc::new(StoreRegistry::from_all_parts(
        fix.store_name.clone(),
        None,
        local_enc_map,
        BTreeMap::new(),
    )?);
    let blobs: Arc<dyn BlobStore> = registry.clone();

    let captured: Arc<tokio::sync::Mutex<Option<ParsedSingleShotUpload>>> =
        Arc::new(tokio::sync::Mutex::new(None));
    let app = single_shot_test_router(SingleShotTestHarness {
        blobs: blobs.clone(),
        registry: Some(registry),
        max_bytes: 1024 * 1024,
        strict_mime: true,
        captured: Some(captured.clone()),
    });

    let boundary = "----lc-enc-boundary";
    let ct = format!("multipart/form-data; boundary={boundary}");
    let secret_marker = b"TOP-SECRET-PASSPORT-PLAINTEXT-MARKER";
    let mut pdf_bytes = b"%PDF-1.4\n%".to_vec();
    pdf_bytes.extend_from_slice(secret_marker);
    pdf_bytes.extend_from_slice(b"\n%%EOF\n");

    // 1. Valid encrypted upload succeeds, bypasses inline_threshold_bytes, holds shared lock,
    //    writes ciphertext (never plaintext) to disk, and decrypts back identically.
    let body = build_multipart_body(
        boundary,
        &[(
            "file",
            Some("secret-doc.pdf"),
            Some("application/pdf"),
            &pdf_bytes,
        )],
    );
    let resp = post_multipart(&app, &ct, Body::from(body)).await?;
    assert_eq!(resp.status(), StatusCode::CREATED);

    let parsed = captured
        .lock()
        .await
        .take()
        .context("expected parsed encrypted upload")?;
    assert_eq!(parsed.reason, DEFAULT_SINGLE_SHOT_UPLOAD_REASON);
    assert_eq!(parsed.filename, "secret-doc.pdf");
    assert_eq!(parsed.mime_type, "application/pdf");

    // Shared write lock MUST currently be held until dropped (exclusive try_lock fails).
    let lock_file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(fix.root.join(MAINTENANCE_LOCK_FILE))?;
    assert!(
        lock_file.try_lock().is_err(),
        "exclusive lock must be blocked while single-shot shared write lock is held"
    );

    let (blob_ref, blob_id) = match &parsed.staged {
        StagedUpload::Blob {
            blob_ref: br @ BlobRef::StoreV1 { store, blob_id },
            size_bytes,
            ..
        } => {
            assert_eq!(store.as_str(), "local_enc");
            assert_eq!(*size_bytes, pdf_bytes.len() as u64);
            (br.clone(), *blob_id)
        }
        other => anyhow::bail!(
            "expected encrypted StoreV1 blob bypassing inline_threshold_bytes, got {}",
            match other {
                StagedUpload::Inline { .. } => "Inline",
                StagedUpload::Blob { .. } => "non-StoreV1 Blob",
            }
        ),
    };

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
    let mut opened = blobs.open_range(&blob_ref, 0, None, None, None).await?;
    let mut decrypted = Vec::new();
    opened.reader.read_to_end(&mut decrypted).await?;
    assert_eq!(decrypted, pdf_bytes);

    // Dropping parsed releases the shared write lock so exclusive maintenance lock succeeds.
    drop(parsed);
    lock_file
        .try_lock()
        .context("exclusive lock must succeed once shared write lock drops")?;
    drop(lock_file);

    // 2. Reject bad metadata after staging and delete the uncommitted encrypted blob.
    for (name, value) in [
        ("unexpected", "boom"),
        ("reason", "bad\nreason"),
        ("description", "bad\ndescription"),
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

    // 3. Failed `commit_staged_upload` (e.g. lost PG commit ACK or DB error) MUST NOT
    //    delete the staged `StoreV1` ciphertext blob, while still releasing the shared lock.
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
    let commit_err_blob_ref = match &parsed_for_commit_err.staged {
        StagedUpload::Blob {
            blob_ref: br @ BlobRef::StoreV1 { .. },
            ..
        } => br.clone(),
        _ => anyhow::bail!("expected StoreV1 staged blob"),
    };

    let unreachable_pool = sqlx::postgres::PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(200))
        .connect_lazy("postgres://myctx_mcp:pw@127.0.0.1:1/context")?;
    let failing_pools = DbPools::from_pools(
        unreachable_pool.clone(),
        unreachable_pool,
        Duration::from_secs(5),
        Duration::from_secs(30),
    );
    let write_ctx = TxContext::read_write(
        myctx_core::validated::UserId::from_non_nil(Uuid::now_v7())?,
        EffectiveScopes::console_full(),
        AUDIT_ACTOR_UI.to_string(),
        Some(parsed_for_commit_err.reason.clone()),
        Duration::from_secs(30),
    );

    let commit_err = commit_single_shot_upload(
        failing_pools,
        write_ctx,
        myctx_files::UploadDestination::Existing(myctx_core::validated::DocumentUuid::now_v7()),
        None,
        false,
        parsed_for_commit_err,
    )
    .await;
    assert!(
        commit_err.is_err(),
        "commit against unreachable pool must fail"
    );

    // The StoreV1 ciphertext MUST remain intact and decryptable after a commit error.
    let mut preserved_opened = blobs
        .open_range(&commit_err_blob_ref, 0, None, None, None)
        .await
        .context("StoreV1 blob must NOT be deleted when commit_staged_upload fails")?;
    let mut preserved_plaintext = Vec::new();
    preserved_opened
        .reader
        .read_to_end(&mut preserved_plaintext)
        .await?;
    assert_eq!(preserved_plaintext, pdf_bytes);

    // Shared write lock must be released once `commit_single_shot_upload` returns.
    let lock_file_after_err = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(fix.root.join(MAINTENANCE_LOCK_FILE))?;
    lock_file_after_err
        .try_lock()
        .context("exclusive lock must succeed after commit_single_shot_upload error")?;

    Ok(())
}

#[tokio::test]
async fn single_shot_streaming_pump_aborts_immediately_when_blob_store_fails() -> anyhow::Result<()>
{
    use std::pin::Pin;

    use axum::body::to_bytes;
    use myctx_blobs::BlobRangeStream;
    use myctx_core::types::{BlobError, BlobMeta, BlobPutResult};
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
            _expected_sha256: Option<&str>,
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

        fn stat(
            &self,
            _blob_ref: &BlobRef,
        ) -> Pin<
            Box<dyn std::future::Future<Output = Result<Option<BlobMeta>, BlobError>> + Send + '_>,
        > {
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
        let blobs: Arc<dyn BlobStore> = Arc::new(FailAfterPrefixBlobStore { read_before_fail });
        let app = single_shot_test_router(SingleShotTestHarness {
            blobs,
            registry: None,
            max_bytes: 1024 * 1024,
            strict_mime: false,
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
            AppError::BadRequest("bad field".into()),
            StatusCode::BAD_REQUEST,
        ),
        (
            AppError::Forbidden("no write".into()),
            StatusCode::FORBIDDEN,
        ),
        (
            AppError::NotFound("no document".into()),
            StatusCode::NOT_FOUND,
        ),
        (
            AppError::Conflict("replace gone".into()),
            StatusCode::CONFLICT,
        ),
        (
            AppError::PayloadTooLarge("too big".into()),
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
        (
            AppError::UnsupportedMediaType("bad mime".into()),
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
        ),
        (
            AppError::ServiceUnavailable("busy".into()),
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

#[cfg(unix)]
#[tokio::test]
async fn single_shot_commit_timeout_retains_write_lock_until_inner_commit_completes()
-> anyhow::Result<()> {
    use std::collections::BTreeMap;

    use axum::Router;
    use axum::middleware;
    use axum::routing::post;
    use myctx_blobs::test_helpers::TestLocalEncFixture;
    use myctx_blobs::{LocalEncryptedBlobStore, MAINTENANCE_LOCK_FILE, StoreRegistry};
    use myctx_core::config::{Config, RecipientPolicy};
    use tower::ServiceExt as _;

    let fix = TestLocalEncFixture::open_new(
        "console-lock-handoff",
        "local_enc",
        RecipientPolicy::PqRequired,
    )
    .await?;
    let files_toml = format!(
        "[files]\n\
         default_store = \"local_enc\"\n\
         inline_threshold_bytes = 0\n\
         max_blob_bytes = 1048576\n\n\
         {}",
        fix.toml_block()
    );
    let files_cfg = Config::from_toml_files_only(&files_toml)?;
    let store = Arc::new(
        LocalEncryptedBlobStore::open(
            fix.store_name.clone(),
            fix.config.clone(),
            &files_cfg,
            &fix.identities_raw,
        )
        .await?,
    );
    let mut local_enc_map = BTreeMap::new();
    local_enc_map.insert(fix.store_name.clone(), store);
    let registry = Arc::new(StoreRegistry::from_all_parts(
        fix.store_name.clone(),
        None,
        local_enc_map,
        BTreeMap::new(),
    )?);

    let (commit_started_tx, commit_started_rx) = tokio::sync::oneshot::channel::<()>();
    let (release_commit_tx, release_commit_rx) = tokio::sync::oneshot::channel::<()>();
    let (commit_done_tx, commit_done_rx) = tokio::sync::oneshot::channel::<()>();

    let channels = Arc::new(tokio::sync::Mutex::new(Some((
        commit_started_tx,
        release_commit_rx,
        commit_done_tx,
    ))));

    let app = Router::new()
        .route(
            "/commit",
            post(move || {
                let registry = registry.clone();
                let channels = channels.clone();
                async move {
                    let Ok(write_lock) = registry.acquire_default_write_lock().await else {
                        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                    };
                    let Some((started_tx, release_rx, done_tx)) = channels.lock().await.take()
                    else {
                        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                    };
                    if run_commit_holding_write_lock(write_lock, async move {
                        assert!(started_tx.send(()).is_ok());
                        assert!(release_rx.await.is_ok());
                        assert!(done_tx.send(()).is_ok());
                        Ok(())
                    })
                    .await
                    .is_err()
                    {
                        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                    }
                    StatusCode::CREATED.into_response()
                }
            }),
        )
        .layer(middleware::from_fn_with_state(
            Duration::from_millis(30),
            single_shot_timeout_middleware,
        ));

    let resp_fut = app.oneshot(
        axum::http::Request::builder()
            .method(Method::POST)
            .uri("/commit")
            .body(Body::empty())?,
    );

    // Drive both the timed-out HTTP request and the inner commit-started signal together.
    let (resp, started_res) = tokio::join!(resp_fut, commit_started_rx);
    started_res.context("inner commit task must start before timeout")?;
    let resp = resp?;
    assert_eq!(resp.status(), StatusCode::REQUEST_TIMEOUT);

    // Even after the outer HTTP future was dropped by `single_shot_timeout_middleware`,
    // the spawned commit task MUST still hold the shared `.maintenance.lock`.
    tokio::task::yield_now().await;
    let lock_file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(fix.root.join(MAINTENANCE_LOCK_FILE))?;
    assert!(
        lock_file.try_lock().is_err(),
        "exclusive lock must remain blocked while detached commit task is unresolved"
    );

    // Allow the inner commit to finish; once it returns, `_write_lock` must be dropped.
    release_commit_tx
        .send(())
        .map_err(|()| anyhow::anyhow!("release_commit_rx dropped unexpectedly"))?;
    commit_done_rx
        .await
        .context("inner commit task must run to completion")?;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        if lock_file.try_lock().is_ok() {
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            anyhow::bail!(
                "exclusive lock must succeed once detached commit task completes and drops _write_lock"
            );
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    Ok(())
}

#[tokio::test]
async fn single_shot_upload_timeout_returns_console_json_error_envelope() -> anyhow::Result<()> {
    use axum::body::{Body, to_bytes};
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
