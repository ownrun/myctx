use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::Json;
use axum::body::Body;
use axum::extract::{FromRequest, Multipart, Path, Query, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use bytes::Bytes;
use futures_util::StreamExt;
use myctx_database::records::files::contents::UploadedFileResult;
use myctx_database::records::files::place::UploadPlace;
use myctx_database::records::quotas::{UploadBudget, upload_budget};
use myctx_database::{Database, ServiceError};
use myctx_transfers::{
    FileStore, FileTransfers, ReservedUpload, Staged, TransferError, UploadToken,
    resolve_upload_mime,
};
use myctx_types::{MimeType, RecordText, UploadFilename, format_bytes};
use serde::Deserialize;
use tokio_util::io::StreamReader;

use crate::error::HttpError;
use crate::headers::apply_json_security_headers;
use crate::headers::{decode_header_filename, verify_same_origin};
use crate::http::escape_html;
use crate::transfers::form::{
    MAX_DESCRIPTION_BYTES, MultipartUploadOpts, ParsedUpload, UploadMimePolicy,
    map_multipart_rejection, parse_and_stage_multipart_upload,
};
use crate::transfers::links::{
    LinksState, apply_interstitial_headers, html_error_page, upload_error_response,
};
use crate::transfers::views::uploaded_file_view;

#[derive(Debug, Deserialize, Default)]
pub struct RawUploadQuery {
    #[serde(default)]
    filename: Option<String>,
}

pub async fn parse_and_stage_gateway_multipart(
    store: &FileStore,
    place: &UploadPlace,
    multipart: Multipart,
    budget: UploadBudget,
    max_bytes: u64,
) -> Result<ParsedUpload, TransferError> {
    let opts = MultipartUploadOpts {
        store,
        budget,
        max_bytes,
        mime_policy: UploadMimePolicy::SniffedAllowlist,
        max_fields: None,
        reject_unnamed_fields: false,
        allow_reason: false,
        place,
        allow_details: false,
        duplicate_file_message: "Only one file may be uploaded per link.",
    };
    parse_and_stage_multipart_upload(opts, multipart).await
}

// Both form and raw uploads renew only while the request body is advancing.
// This flag is private to this request. PostgreSQL decides who owns the claim.
fn track_progress(body: Body) -> (Body, impl FnMut() -> bool) {
    let progress = Arc::new(AtomicBool::new(false));
    let flag = progress.clone();
    let stream = body.into_data_stream().inspect(move |chunk| {
        if chunk.as_ref().is_ok_and(|bytes| !bytes.is_empty()) {
            flag.store(true, Ordering::Relaxed);
        }
    });
    (Body::from_stream(stream), move || {
        progress.swap(false, Ordering::Relaxed)
    })
}

/// `POST /u/{tok}`: 2-phase locked streaming multipart upload (1 file max, O(1) RAM for `blob_dir`).
pub async fn post_upload_file(
    State(LinksState {
        transfers,
        database,
        public_base_url,
    }): State<LinksState>,
    Path(tok): Path<UploadToken>,
    request: Request,
) -> Response {
    if !verify_same_origin(request.headers(), &public_base_url) {
        return html_error_page(
            StatusCode::FORBIDDEN,
            "Cross-origin upload blocked",
            "Uploads must be submitted directly from the upload page.",
        );
    }

    let (parts, body) = request.into_parts();
    let (body, progress) = track_progress(body);
    let multipart =
        match Multipart::from_request(Request::from_parts(parts, body), &transfers).await {
            Ok(form) => form,
            Err(err) => {
                let maximum = transfers.options().max_blob_bytes;
                return upload_error_response(map_multipart_rejection(err, maximum));
            }
        };
    // Validate and atomically lock the upload token BEFORE acquiring `transfer_semaphore`
    // so unauthenticated bogus-token floods can never starve legitimate transfers.
    let reservation = match transfers.reserve_upload(&tok).await {
        Ok(c) => c,
        Err(TransferError::NotFound(msg)) => {
            return html_error_page(StatusCode::NOT_FOUND, "Link expired", &msg);
        }
        Err(TransferError::Conflict(msg)) => {
            return html_error_page(StatusCode::CONFLICT, "Upload unavailable", &msg);
        }
        Err(err) => return upload_error_response(err),
    };

    let result = match reservation
        .run_with_progress(
            async {
                let _permit = transfers.acquire().await?;
                upload_from_link(
                    &transfers,
                    &database,
                    &reservation,
                    LinkBody::Form(multipart),
                )
                .await
            },
            progress,
        )
        .await
    {
        Ok(result) => result,
        Err(err) => return upload_error_response(err),
    };

    let escaped_name = escape_html(&result.filename);
    let escaped_mime = escape_html(&result.mime_type);
    let saved_as = match (
        reservation.link().place.replaced_version(),
        result.document_id,
    ) {
        (Some(_), _) => "Saved as a new version of the file.",
        (None, Some(_)) => "Attached to the document.",
        (None, None) => "Saved in myctx.",
    };
    let size_label = format_bytes(result.size_bytes);
    let short_sha: String = result.checksum.chars().take(12).collect();
    let file_id = result.file_id;

    let html = format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>myctx - Upload Complete</title>
<style>
body{{font-family:-apple-system,BlinkMacSystemFont,sans-serif;max-width:480px;margin:40px auto;padding:0 18px;color:#111;background:#fafafa}}
.card{{background:#fff;border:1px solid #d1fae5;border-radius:14px;padding:24px;box-shadow:0 1px 3px rgba(0,0,0,.05)}}
h1{{font-size:1.25rem;margin:0 0 8px;color:#065f46}}
p{{color:#374151;font-size:.95rem;line-height:1.5;margin:0 0 12px}}
.details{{background:#f9fafb;border:1px solid #e5e7eb;border-radius:10px;padding:12px;font-size:.88rem;line-height:1.55}}
code{{font-family:ui-monospace,SFMono-Regular,monospace;font-size:.84rem}}
</style>
</head>
<body>
<div class="card">
<h1>Upload Complete</h1>
<p>{saved_as} You can close this tab and return to Claude or Grok.</p>
<div class="details">
<div><strong>File:</strong> {escaped_name}</div>
<div><strong>Type:</strong> {escaped_mime} &middot; {size_label}</div>
<div><strong>SHA-256:</strong> <code>{short_sha}...</code></div>
<div><strong>ID:</strong> <code>{file_id}</code></div>
</div>
</div>
</body>
</html>"#
    );

    let mut resp = (StatusCode::OK, Html(html)).into_response();
    apply_interstitial_headers(
        resp.headers_mut(),
        "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
    );
    resp
}

/// `PUT /u/{tok}/raw`: Programmatic 2-phase locked streaming upload for CLI/agent callers
/// (e.g., `curl -X PUT --data-binary @scan.pdf -H "X-Filename: scan.pdf"`).
///
/// Rejects any request carrying a browser `Origin` header (`403`), streams bytes in O(1) RAM
/// into the store, and returns
/// `201 Created` JSON metadata.
pub async fn put_upload_raw(
    State(LinksState {
        transfers,
        database,
        ..
    }): State<LinksState>,
    Path(tok): Path<UploadToken>,
    Query(query): Query<RawUploadQuery>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    raw_upload(&transfers, &database, &tok, query, headers, body)
        .await
        .unwrap_or_else(HttpError::into_response)
}

async fn raw_upload(
    transfers: &FileTransfers,
    database: &Database,
    tok: &UploadToken,
    query: RawUploadQuery,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, TransferError> {
    if headers.contains_key(header::ORIGIN) {
        return Err(ServiceError::NotAllowed(
            "Cross-origin browser requests are not allowed on raw upload endpoints.".to_string(),
        )
        .into());
    }

    let (body, progress) = track_progress(body);
    let input = LinkBody::raw(&headers, query, body)?;
    // The link comes first, as in `post_upload_file`. The reservation gives it back if no place becomes free.
    let reservation = transfers.reserve_upload(tok).await?;

    let result = reservation
        .run_with_progress(
            async {
                let _permit = transfers.acquire().await?;
                upload_from_link(transfers, database, &reservation, input).await
            },
            progress,
        )
        .await?;
    let mut resp = (StatusCode::CREATED, Json(uploaded_file_view(result))).into_response();
    apply_json_security_headers(resp.headers_mut());
    Ok(resp)
}

enum LinkBody {
    Form(Multipart),
    Raw {
        body: Body,
        filename: UploadFilename,
        mime_type: Option<String>,
        description: Option<RecordText>,
    },
}

impl LinkBody {
    fn raw(headers: &HeaderMap, query: RawUploadQuery, body: Body) -> Result<Self, TransferError> {
        let name = match headers.get("x-filename") {
            Some(value) => decode_header_filename(std::str::from_utf8(value.as_bytes()).map_err(
                |_not_text| TransferError::Invalid("X-Filename header must be valid UTF-8.".into()),
            )?),
            None => query.filename.ok_or_else(|| {
                TransferError::Invalid(
                    "Missing filename: provide X-Filename header or ?filename= query parameter."
                        .into(),
                )
            })?,
        };
        let filename = UploadFilename::try_from_path(&name)?;
        let description = if let Some(value) = headers.get("x-description") {
            if value.as_bytes().len() > MAX_DESCRIPTION_BYTES {
                return Err(TransferError::TooLarge(format!(
                    "X-Description header exceeds maximum allowed size of {MAX_DESCRIPTION_BYTES} bytes."
                )));
            }
            let text = std::str::from_utf8(value.as_bytes()).map_err(|_not_text| {
                TransferError::Invalid("X-Description header must be valid UTF-8.".into())
            })?;
            Some(RecordText::try_entered(text.trim())?)
        } else {
            None
        };
        let mime_type = match headers.get(header::CONTENT_TYPE) {
            Some(value) => {
                let text = value
                    .to_str()
                    .map_err(|_not_text| {
                        TransferError::Invalid("Content-Type header must be valid ASCII.".into())
                    })?
                    .trim();
                if text.is_empty() {
                    None
                } else {
                    Some(MimeType::from_header(text).map(MimeType::into_inner).map_err(|_invalid| {
                        TransferError::Invalid(
                            "Invalid Content-Type header (expected lowercase type/subtype such as application/pdf or text/plain).".into(),
                        )
                    })?)
                }
            }
            None => None,
        };
        Ok(Self::Raw {
            body,
            filename,
            mime_type,
            description,
        })
    }
}

/// Both single-use link formats authorize before reading bytes and keep the link reserved until the file is published.
/// Only a committed upload consumes the link.
async fn upload_from_link(
    transfers: &FileTransfers,
    database: &Database,
    reservation: &ReservedUpload<'_>,
    input: LinkBody,
) -> Result<UploadedFileResult, TransferError> {
    let link = reservation.link();
    link.place.preflight(database, &link.caller).await?;
    let budget = upload_budget(database, &link.caller, (&link.place).into()).await?;
    let maximum = transfers.options().max_blob_bytes;
    let limit = budget.file_limit(maximum);
    let (file, default_reason) = match input {
        LinkBody::Form(multipart) => (
            parse_and_stage_gateway_multipart(
                transfers.store(),
                &link.place,
                multipart,
                budget,
                maximum,
            )
            .await?,
            "Mobile file upload",
        ),
        LinkBody::Raw {
            body,
            filename,
            mime_type,
            description,
        } => {
            if let Some(description) = &description {
                link.place.check_description(description)?;
            }
            let (filename, mime_type, staged) = stage_raw_body_stream(
                transfers.store(),
                body,
                filename.as_str(),
                mime_type.as_deref(),
                limit,
            )
            .await
            .map_err(|err| crate::transfers::upload_stream_error(budget, maximum, err))?;
            (
                ParsedUpload {
                    filename,
                    mime_type,
                    description,
                    reason: None,
                    place: None,
                    staged,
                },
                "Programmatic file upload",
            )
        }
    };
    reservation
        .publish(
            file.filename,
            file.description,
            file.mime_type,
            file.staged,
            default_reason,
        )
        .await
}

/// Classify an Axum body stream error, mapping `DefaultBodyLimit` / `LengthLimitError`
/// to `413 Payload Too Large` and other transport failures to `400 Bad Request`.
fn map_body_stream_error(err: axum::Error, max_bytes: u64) -> TransferError {
    if crate::transfers::is_body_limit(&err) {
        return TransferError::TooLarge(format!(
            "File exceeds maximum allowed size of {}.",
            format_bytes(max_bytes)
        ));
    }
    TransferError::Interrupted(format!("Upload stream interrupted: {err}"))
}

/// Stream a raw HTTP request `Body` (`PUT /u/{tok}/raw`) into the store (O(1) RAM)
/// Rejects 0-byte bodies (`400`) and bodies exceeding `max_bytes` (`413`).
pub async fn stage_raw_body_stream(
    store: &FileStore,
    body: Body,
    filename: &str,
    explicit_mime: Option<&str>,
    max_bytes: u64,
) -> Result<(String, String, Staged), TransferError> {
    let mut stream = body.into_data_stream();

    // Read >= 12 bytes first to reject 0-byte uploads and sniff magic bytes cleanly.
    let mut prefix = Vec::with_capacity(64);
    let mut hit_eof = false;
    while prefix.len() < 12 {
        match stream.next().await {
            Some(Ok(chunk)) => {
                if (prefix.len() as u64).saturating_add(chunk.len() as u64) > max_bytes {
                    return Err(TransferError::TooLarge(format!(
                        "File exceeds maximum allowed size of {}.",
                        format_bytes(max_bytes)
                    )));
                }
                prefix.extend_from_slice(&chunk);
            }
            Some(Err(err)) => {
                return Err(map_body_stream_error(err, max_bytes));
            }
            None => {
                hit_eof = true;
                break;
            }
        }
    }

    if prefix.is_empty() {
        return Err(TransferError::Invalid(
            "Uploaded file is empty.".to_string(),
        ));
    }

    let resolved_mime = resolve_upload_mime(explicit_mime, &prefix, false)?;
    let filename = UploadFilename::try_with_mime(filename, &resolved_mime)?.into_inner();

    if hit_eof {
        let staged = store
            .stage(Box::pin(std::io::Cursor::new(prefix)), max_bytes)
            .await?;
        return Ok((filename, resolved_mime, staged));
    }

    let staged = stage_rest_of_stream(store, prefix, stream, max_bytes).await?;
    Ok((filename, resolved_mime, staged))
}

async fn stage_rest_of_stream(
    store: &FileStore,
    prefix: Vec<u8>,
    stream: axum::body::BodyDataStream,
    max_bytes: u64,
) -> Result<Staged, TransferError> {
    // Stream directly via StreamReader so any mid-stream transport or LengthLimitError
    // propagates as an io::Error into `stage` (aborting & unlinking the `.part` file
    // immediately instead of committing a partial orphan blob on EOF).
    let captured_err: Arc<std::sync::Mutex<Option<TransferError>>> =
        Arc::new(std::sync::Mutex::new(None));
    let err_slot = captured_err.clone();

    let tail = stream.map(move |chunk| {
        chunk.map_err(|axum_err| {
            let mapped = map_body_stream_error(axum_err, max_bytes);
            let kind = match &mapped {
                TransferError::TooLarge(_) => std::io::ErrorKind::InvalidData,
                _ => std::io::ErrorKind::BrokenPipe,
            };
            let msg = mapped.to_string();
            if let Ok(mut guard) = err_slot.lock()
                && guard.is_none()
            {
                *guard = Some(mapped);
            }
            std::io::Error::new(kind, msg)
        })
    });

    let combined = futures_util::stream::iter([Ok(Bytes::from(prefix))]).chain(tail);
    let reader = StreamReader::new(combined);

    match store.stage(Box::pin(reader), max_bytes).await {
        Ok(staged) => Ok(staged),
        Err(stage_err) => {
            if let Ok(mut guard) = captured_err.lock()
                && let Some(stream_err) = guard.take()
            {
                return Err(stream_err);
            }
            Err(stage_err.into())
        }
    }
}
