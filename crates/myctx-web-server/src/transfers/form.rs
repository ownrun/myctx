use axum::extract::Multipart;
use axum::extract::multipart::{Field, MultipartError, MultipartRejection};
use axum::http::StatusCode;
use futures_util::StreamExt as _;
use myctx_console_api::transfers::NewFileDetails;
use myctx_database::records::files::place::UploadPlace;
use myctx_transfers::{
    AllowedTypes, FileTransfers, IncomingFile, ReceivedFile, TransferError, UploadName,
};
use myctx_types::{AuditReason, RecordText};

use crate::transfers::upload::file_details;

/// Byte cap of each text field of an upload form and of the `X-Description` header.
pub const MAX_DESCRIPTION_BYTES: usize = 64 * 1024;

/// Map an Axum `MultipartRejection` into a bounded `TransferError` (preserving `413 Payload Too Large`).
pub fn map_multipart_rejection(rej: MultipartRejection, max_bytes: u64) -> TransferError {
    if rej.status() == StatusCode::PAYLOAD_TOO_LARGE {
        return TransferError::file_too_large(max_bytes);
    }
    TransferError::Invalid(format!(
        "Invalid multipart upload request: {}",
        rej.body_text()
    ))
}

/// Map an Axum `MultipartError` into a bounded `TransferError` (preserving `413 Payload Too Large`
/// including nested `http_body_util::LengthLimitError` causes).
fn map_multipart_error(err: MultipartError, max_bytes: u64) -> TransferError {
    if err.status() == StatusCode::PAYLOAD_TOO_LARGE {
        return TransferError::file_too_large(max_bytes);
    }
    // Axum has this status for a body that it could not read to its end. A form that is wrong has 400.
    if err.status() == StatusCode::INTERNAL_SERVER_ERROR {
        return TransferError::Interrupted(format!(
            "Upload stream interrupted: {}",
            err.body_text()
        ));
    }
    TransferError::Invalid(format!(
        "Invalid multipart upload stream: {}",
        err.body_text()
    ))
}

/// Read a small multipart text field chunk-by-chunk with a hard byte cap, rejecting file parts,
/// invalid UTF-8, NUL bytes, and oversized payloads (mapping framing length-limit errors to `413`).
async fn read_text_field(
    mut field: Field<'_>,
    field_name: &str,
    max_body_bytes: u64,
) -> Result<String, TransferError> {
    if field.file_name().is_some() {
        return Err(TransferError::Invalid(format!(
            "Field `{field_name}` must be a text field, not a file."
        )));
    }
    let mut buf = Vec::new();
    while let Some(chunk) = field
        .chunk()
        .await
        .map_err(|err| map_multipart_error(err, max_body_bytes))?
    {
        if buf.len().saturating_add(chunk.len()) > MAX_DESCRIPTION_BYTES {
            return Err(TransferError::TooLarge(format!(
                "Field `{field_name}` exceeds maximum allowed size of {MAX_DESCRIPTION_BYTES} bytes."
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    let text = String::from_utf8(buf).map_err(|_not_text| {
        TransferError::Invalid(format!("Field `{field_name}` must be valid UTF-8."))
    })?;
    if text.contains('\0') {
        return Err(TransferError::Invalid(format!(
            "Field `{field_name}` contains invalid NUL characters."
        )));
    }
    Ok(text)
}

/// What the name and the type of the multipart `file` field mean.
#[derive(Debug, Clone, Copy)]
pub enum UploadMimePolicy {
    /// The page of a link takes only known types, whatever the browser says. A file without a name is called "upload".
    SniffedAllowlist,
    /// A file needs a name. Use its first bytes when the declared type is missing or generic.
    Declared(AllowedTypes),
}

/// Caller policy for [`parse_and_stage_multipart_upload`].
pub struct MultipartUploadOpts<'a> {
    pub transfers: &'a FileTransfers,
    pub incoming: IncomingFile<'a>,
    pub mime_policy: UploadMimePolicy,
    /// Maximum number of form parts accepted before rejecting the request.
    pub max_fields: Option<usize>,
    /// Reject parts without a field name as malformed instead of as unexpected fields.
    pub reject_unnamed_fields: bool,
    /// Accept an optional `reason` text field.
    pub allow_reason: bool,
    /// Where the file goes.
    pub place: &'a UploadPlace,
    /// Accept an optional `details` field with JSON for a new file.
    pub allow_details: bool,
    /// `400` body returned when a second `file` part arrives.
    pub duplicate_file_message: &'static str,
}

/// A form that was right, with its file in the store.
pub struct ParsedUpload {
    pub description: Option<RecordText>,
    pub reason: Option<String>,
    /// Where the file goes, if the form had details for it.
    pub place: Option<UploadPlace>,
    pub file: ReceivedFile,
}

fn parse_details(text: &str) -> Result<NewFileDetails, TransferError> {
    serde_json::from_str(text)
        .map_err(|err| TransferError::Invalid(format!("Invalid `details` in upload: {err}")))
}

async fn read_unique_text_field<T>(
    slot: &mut Option<T>,
    field: Field<'_>,
    field_name: &str,
    normalize: impl FnOnce(&str) -> Result<T, TransferError>,
    max_body_bytes: u64,
) -> Result<(), TransferError> {
    if slot.is_some() {
        return Err(TransferError::Invalid(format!(
            "Duplicate {field_name} field in upload."
        )));
    }
    let text = read_text_field(field, field_name, max_body_bytes).await?;
    *slot = Some(normalize(&text)?);
    Ok(())
}

/// Parse a `multipart/form-data` upload with exactly 1 `file` part plus optional `description`
/// (and, when allowed, `reason`) text parts, and store the file without publishing it.
pub async fn parse_and_stage_multipart_upload(
    opts: MultipartUploadOpts<'_>,
    mut multipart: Multipart,
) -> Result<ParsedUpload, TransferError> {
    let max_bytes = opts.transfers.options().max_blob_bytes;
    let mut incoming = Some(opts.incoming);
    let mut field_count: usize = 0;
    let mut description: Option<RecordText> = None;
    let mut reason: Option<String> = None;
    let mut place: Option<UploadPlace> = None;
    let mut file: Option<ReceivedFile> = None;

    let loop_res: Result<(), TransferError> = async {
        loop {
            let next_field = match multipart.next_field().await {
                Ok(Some(f)) => f,
                Ok(None) => break,
                Err(err) => return Err(map_multipart_error(err, max_bytes)),
            };

            field_count += 1;
            if let Some(max_fields) = opts.max_fields
                && field_count > max_fields
            {
                return Err(TransferError::Invalid(format!(
                    "Too many multipart fields in upload (maximum {max_fields})."
                )));
            }

            let field_name = next_field.name().unwrap_or("").to_string();
            if field_name.is_empty() && opts.reject_unnamed_fields {
                return Err(TransferError::Invalid(
                    "Malformed multipart field: missing field name.".to_string(),
                ));
            }

            match field_name.as_str() {
                "description" => {
                    read_unique_text_field(
                        &mut description,
                        next_field,
                        "description",
                        |text| {
                            let text = RecordText::try_entered(text.trim())?;
                            opts.place.check_description(&text)?;
                            Ok(text)
                        },
                        max_bytes,
                    )
                    .await?;
                }
                "reason" if opts.allow_reason => {
                    read_unique_text_field(
                        &mut reason,
                        next_field,
                        "reason",
                        |text| {
                            Ok(AuditReason::try_optional(Some(text))?
                                .map(AuditReason::into_inner)
                                .unwrap_or_default())
                        },
                        max_bytes,
                    )
                    .await?;
                }
                "details" if opts.allow_details => {
                    read_unique_text_field(
                        &mut place,
                        next_field,
                        "details",
                        |text| {
                            Ok(opts
                                .place
                                .clone()
                                .with_details(file_details(parse_details(text)?))?)
                        },
                        max_bytes,
                    )
                    .await?;
                }
                "file" => {
                    let Some(incoming) = incoming.take() else {
                        return Err(TransferError::Invalid(
                            opts.duplicate_file_message.to_string(),
                        ));
                    };
                    let name = next_field.file_name().unwrap_or_default().to_owned();
                    let declared = next_field.content_type().map(str::to_owned);
                    let (name, declared, allowed) = match opts.mime_policy {
                        UploadMimePolicy::SniffedAllowlist if name.is_empty() => {
                            ("upload", None, AllowedTypes::OnlyKnown)
                        }
                        UploadMimePolicy::SniffedAllowlist => {
                            (name.as_str(), None, AllowedTypes::OnlyKnown)
                        }
                        UploadMimePolicy::Declared(allowed) => {
                            (name.as_str(), declared.as_deref(), allowed)
                        }
                    };
                    let bytes = next_field
                        .map(|chunk| chunk.map_err(|err| map_multipart_error(err, max_bytes)));
                    file = Some(
                        incoming
                            .receive(UploadName::Path(name), declared, allowed, bytes)
                            .await?,
                    );
                }
                _ => {
                    return Err(TransferError::Invalid(
                        "Unexpected form field in upload.".to_string(),
                    ));
                }
            }
        }
        Ok(())
    }
    .await;

    if let Err(err) = loop_res {
        if let Some(file) = file {
            opts.transfers.discard(file).await;
        }
        return Err(err);
    }

    let Some(file) = file else {
        return Err(TransferError::Invalid(
            "No file was included in the upload.".to_string(),
        ));
    };

    Ok(ParsedUpload {
        description,
        reason,
        place,
        file,
    })
}

#[cfg(test)]
mod tests {
    use anyhow::Context as _;
    use axum::body::Body;
    use axum::extract::FromRequest as _;
    use axum::http::{Request, header};

    use super::*;

    async fn description(value: &str) -> anyhow::Result<Result<String, TransferError>> {
        let body = format!(
            "--form\r\nContent-Disposition: form-data; name=\"description\"\r\n\r\n{value}\r\n--form--\r\n"
        );
        let request = Request::post("/")
            .header(header::CONTENT_TYPE, "multipart/form-data; boundary=form")
            .body(Body::from(body))?;
        let mut form = Multipart::from_request(request, &()).await?;
        let field = form.next_field().await?.context("missing description")?;
        Ok(read_text_field(field, "description", 1024 * 1024).await)
    }

    #[tokio::test]
    async fn a_description_has_its_own_byte_limit() -> anyhow::Result<()> {
        assert_eq!(description("   ").await??.trim(), "");
        assert_eq!(
            description("Passport bio page").await??,
            "Passport bio page"
        );
        let full = "é".repeat(MAX_DESCRIPTION_BYTES / 2);
        assert_eq!(description(&full).await??, full);
        assert!(matches!(
            description(&format!("{full}b")).await?,
            Err(TransferError::TooLarge(_))
        ));
        Ok(())
    }
}
