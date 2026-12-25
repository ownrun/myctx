use std::time::{Duration, SystemTime};

use bytes::Bytes;
use http::StatusCode;
use serde::{Deserialize, Serialize};

use super::client::normalize_etag;
use super::types::{
    CompletedPart, DeleteObjectError, DeleteObjectsOutput, ListObjectsV2Output, S3Error,
    S3ListedObject,
};

#[derive(Serialize)]
#[serde(rename = "CompleteMultipartUpload")]
struct CompleteMultipartUploadXml<'a> {
    #[serde(rename = "Part")]
    parts: Vec<CompletePartXml<'a>>,
}

#[derive(Serialize)]
struct CompletePartXml<'a> {
    #[serde(rename = "PartNumber")]
    part_number: u32,
    #[serde(rename = "ETag")]
    etag: &'a str,
}

#[derive(Serialize)]
#[serde(rename = "Delete")]
struct DeleteObjectsRequestXml<'a> {
    #[serde(rename = "Quiet")]
    quiet: bool,
    #[serde(rename = "Object")]
    objects: Vec<DeleteObjectKeyXml<'a>>,
}

#[derive(Serialize)]
struct DeleteObjectKeyXml<'a> {
    #[serde(rename = "Key")]
    key: &'a str,
}

#[derive(Deserialize)]
enum S3ErrorRootXml {
    #[serde(rename = "Error")]
    Error(S3ErrorXml),
}

#[derive(Deserialize)]
struct S3ErrorXml {
    #[serde(rename = "Code", default)]
    code: String,
    #[serde(rename = "Message", default)]
    message: String,
}

#[derive(Deserialize)]
struct InitiateMultipartUploadResultXml {
    #[serde(rename = "UploadId", default)]
    upload_id: String,
}

#[derive(Deserialize)]
struct CompleteMultipartUploadResultXml {
    #[serde(rename = "ETag", default)]
    etag: String,
}

#[derive(Deserialize)]
struct ListBucketResultXml {
    #[serde(rename = "IsTruncated", default)]
    is_truncated: Option<String>,
    #[serde(rename = "NextContinuationToken", default)]
    next_continuation_token: Option<String>,
    #[serde(rename = "Contents", default)]
    contents: Vec<ListContentsXml>,
}

#[derive(Deserialize)]
struct ListContentsXml {
    #[serde(rename = "Key", default)]
    key: String,
    #[serde(rename = "Size", default)]
    size: Option<String>,
    #[serde(rename = "ETag", default)]
    etag: Option<String>,
    #[serde(rename = "LastModified", default)]
    last_modified: Option<String>,
}

#[derive(Deserialize)]
struct DeleteResultXml {
    #[serde(rename = "Deleted", default)]
    deleted: Vec<DeletedEntryXml>,
    #[serde(rename = "Error", default)]
    errors: Vec<DeleteErrorEntryXml>,
}

#[derive(Deserialize)]
struct DeletedEntryXml {
    #[serde(rename = "Key", default)]
    key: Option<String>,
}

#[derive(Deserialize)]
struct DeleteErrorEntryXml {
    #[serde(rename = "Key", default)]
    key: String,
    #[serde(rename = "Code", default)]
    code: String,
    #[serde(rename = "Message", default)]
    message: String,
}

pub fn build_complete_multipart_xml(parts: &[CompletedPart]) -> Result<Bytes, S3Error> {
    let payload = CompleteMultipartUploadXml {
        parts: parts
            .iter()
            .map(|p| CompletePartXml {
                part_number: p.part_number,
                etag: &p.etag,
            })
            .collect(),
    };
    let xml = quick_xml::se::to_string(&payload)
        .map_err(|e| S3Error::Protocol(format!("XML encode error: {e}")))?;
    Ok(Bytes::from(xml))
}

pub fn build_delete_objects_xml(keys: &[String]) -> Result<Bytes, S3Error> {
    let payload = DeleteObjectsRequestXml {
        quiet: false,
        objects: keys.iter().map(|k| DeleteObjectKeyXml { key: k }).collect(),
    };
    let xml = quick_xml::se::to_string(&payload)
        .map_err(|e| S3Error::Protocol(format!("XML encode error: {e}")))?;
    Ok(Bytes::from(xml))
}

/// Detect top-level `<Error><Code>...</Code><Message>...</Message></Error>` in any S3 XML body
/// (including HTTP `200 OK` responses from `CompleteMultipartUpload`!).
pub fn try_parse_s3_xml_error(
    xml: &str,
    status: StatusCode,
    retry_after: Option<Duration>,
) -> Option<S3Error> {
    let S3ErrorRootXml::Error(S3ErrorXml { code, message }) = quick_xml::de::from_str(xml).ok()?;

    let status_u16 = status.as_u16();
    if status == StatusCode::PRECONDITION_FAILED || code == "PreconditionFailed" {
        return Some(S3Error::PreconditionFailed {
            status: status_u16,
            code,
            message,
        });
    }
    if status == StatusCode::RANGE_NOT_SATISFIABLE || code == "InvalidRange" {
        return Some(S3Error::RangeNotSatisfiable {
            status: status_u16,
            message,
        });
    }
    Some(S3Error::HttpStatus {
        status: status_u16,
        code,
        message,
        retry_after,
    })
}

pub fn parse_initiate_multipart_upload_xml(xml: &str) -> Result<String, S3Error> {
    let parsed: InitiateMultipartUploadResultXml = quick_xml::de::from_str(xml).map_err(|e| {
        S3Error::Protocol(format!(
            "failed parsing InitiateMultipartUploadResult XML: {e}"
        ))
    })?;
    let trimmed = parsed.upload_id.trim();
    if trimmed.is_empty() {
        return Err(S3Error::Protocol(
            "CreateMultipartUpload response missing <UploadId>".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

pub fn parse_complete_multipart_xml(xml: &str) -> Result<String, S3Error> {
    let parsed: CompleteMultipartUploadResultXml = quick_xml::de::from_str(xml).map_err(|e| {
        S3Error::Protocol(format!(
            "failed parsing CompleteMultipartUploadResult XML: {e}"
        ))
    })?;
    normalize_etag(&parsed.etag)
}

pub fn parse_list_objects_v2_xml(xml: &str) -> Result<ListObjectsV2Output, S3Error> {
    let parsed: ListBucketResultXml = quick_xml::de::from_str(xml)
        .map_err(|e| S3Error::Protocol(format!("failed parsing ListObjectsV2 XML: {e}")))?;

    let is_truncated = parsed
        .is_truncated
        .as_deref()
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));
    let mut next_continuation_token = parsed
        .next_continuation_token
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let mut objects = Vec::with_capacity(parsed.contents.len());
    parsed.contents.into_iter().try_for_each(|entry| {
        if entry.key.is_empty() {
            return Ok::<_, S3Error>(());
        }
        let size = match entry.size {
            Some(raw) => raw.trim().parse::<u64>().map_err(|_not_a_number| {
                S3Error::Protocol(format!("invalid <Size> in ListObjectsV2: {raw:?}"))
            })?,
            None => 0,
        };
        let etag = match entry.etag {
            Some(raw) if !raw.trim().is_empty() => Some(normalize_etag(&raw)?),
            _ => None,
        };
        let last_modified_raw = entry.last_modified.ok_or_else(|| {
            S3Error::Protocol(format!(
                "missing <LastModified> in ListObjectsV2 entry for key {:?}",
                entry.key
            ))
        })?;
        let last_modified = last_modified_raw
            .trim()
            .parse::<jiff::Timestamp>()
            .and_then(SystemTime::try_from)
            .map_err(|_not_a_date| {
                S3Error::Protocol(format!(
                    "invalid <LastModified> in ListObjectsV2: {last_modified_raw:?}"
                ))
            })?;

        objects.push(S3ListedObject {
            key: entry.key,
            size,
            etag,
            last_modified,
        });
        Ok::<_, S3Error>(())
    })?;

    if is_truncated && next_continuation_token.is_none() {
        return Err(S3Error::Protocol(
            "ListObjectsV2 returned IsTruncated=true without NextContinuationToken".to_string(),
        ));
    }
    if !is_truncated {
        next_continuation_token = None;
    }

    Ok(ListObjectsV2Output {
        objects,
        is_truncated,
        next_continuation_token,
    })
}

pub fn parse_delete_objects_xml(xml: &str) -> Result<DeleteObjectsOutput, S3Error> {
    let parsed: DeleteResultXml = quick_xml::de::from_str(xml)
        .map_err(|e| S3Error::Protocol(format!("failed parsing DeleteResult XML: {e}")))?;

    let deleted = parsed.deleted.into_iter().filter_map(|d| d.key).collect();
    let errors = parsed
        .errors
        .into_iter()
        .map(|e| DeleteObjectError {
            key: e.key,
            code: e.code,
            message: e.message,
        })
        .collect();

    Ok(DeleteObjectsOutput { deleted, errors })
}
