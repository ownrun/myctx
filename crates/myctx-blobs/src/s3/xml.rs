use std::time::{Duration, SystemTime};

use bytes::Bytes;
use http::StatusCode;
use serde::{Deserialize, Serialize};

use crate::s3::types::{
    CompletedPart, DeleteObjectError, DeleteObjectsOutput, ListObjectsV2Output, S3Error,
    S3ListedObject, normalize_etag,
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

#[cfg(test)]
mod tests {
    use anyhow::Result;
    use rstest::rstest;

    use super::*;

    #[test]
    fn a_list_with_a_missing_or_wrong_value_is_refused() {
        // Missing <LastModified> must fail closed (never UNIX_EPOCH)
        let missing_lm = r#"<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>k1</Key><Size>10</Size></Contents></ListBucketResult>"#;
        assert!(parse_list_objects_v2_xml(missing_lm).is_err());

        // Unparseable <LastModified> must fail closed
        let bad_lm = r#"<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>k1</Key><Size>10</Size><LastModified>not-a-date</LastModified></Contents></ListBucketResult>"#;
        assert!(parse_list_objects_v2_xml(bad_lm).is_err());

        // IsTruncated=true without NextContinuationToken must fail closed
        let missing_tok = r#"<ListBucketResult><IsTruncated>true</IsTruncated><Contents><Key>k1</Key><Size>10</Size><LastModified>2026-12-15T00:00:00Z</LastModified></Contents></ListBucketResult>"#;
        assert!(parse_list_objects_v2_xml(missing_tok).is_err());
    }

    #[test]
    fn xml_serde_handles_error_root_and_interleaved_delete_result() -> Result<()> {
        // Only top-level <Error> matches try_parse_s3_xml_error (not CompleteMultipartUploadResult)
        let ok_complete = r#"<?xml version="1.0" encoding="UTF-8"?><CompleteMultipartUploadResult><ETag>"abc"</ETag></CompleteMultipartUploadResult>"#;
        assert!(try_parse_s3_xml_error(ok_complete, StatusCode::OK, None).is_none());

        let err_xml = r#"<?xml version="1.0" encoding="UTF-8"?><Error xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Code>InternalError</Code><Message>try again</Message></Error>"#;
        let parsed_err = try_parse_s3_xml_error(err_xml, StatusCode::OK, None);
        assert!(matches!(
            parsed_err,
            Some(S3Error::HttpStatus { status: 200, ref code, ref message, .. })
                if code == "InternalError" && message == "try again"
        ));

        // Interleaved <Deleted> and <Error> in <DeleteResult> (requires overlapped-lists)
        let interleaved = r#"<DeleteResult><Deleted><Key>a&amp;1</Key></Deleted><Error><Key>b</Key><Code>AccessDenied</Code><Message>denied</Message></Error><Deleted><Key>c</Key></Deleted></DeleteResult>"#;
        let del = parse_delete_objects_xml(interleaved)?;
        assert_eq!(del.deleted, vec!["a&1".to_string(), "c".to_string()]);
        assert_eq!(del.errors.len(), 1);
        assert_eq!(del.errors[0].key, "b");
        assert_eq!(del.errors[0].code, "AccessDenied");

        // XML encoders escape entities cleanly
        let cmp_xml = build_complete_multipart_xml(&[CompletedPart {
            part_number: 1,
            etag: "\"etag\"".to_string(),
        }])?;
        assert_eq!(
            std::str::from_utf8(&cmp_xml)?,
            "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>\"etag\"</ETag></Part></CompleteMultipartUpload>"
        );
        let del_req = build_delete_objects_xml(&["a&b".to_string()])?;
        assert_eq!(
            std::str::from_utf8(&del_req)?,
            "<Delete><Quiet>false</Quiet><Object><Key>a&amp;b</Key></Object></Delete>"
        );
        Ok(())
    }

    #[rstest]
    #[case::the_last_page_has_no_token(
        "false",
        "<NextContinuationToken>more</NextContinuationToken>",
        Some(None)
    )]
    #[case::a_page_in_the_middle(
        "true",
        "<NextContinuationToken>more</NextContinuationToken>",
        Some(Some("more"))
    )]
    #[case::an_empty_token("true", "<NextContinuationToken></NextContinuationToken>", None)]
    #[case::no_token("true", "", None)]
    fn a_list_goes_on_only_if_s3_says_so_and_how(
        #[case] truncated: &str,
        #[case] token: &str,
        #[case] next: Option<Option<&str>>,
    ) {
        let xml = format!(
            "<ListBucketResult><IsTruncated>{truncated}</IsTruncated>{token}</ListBucketResult>"
        );
        let page = parse_list_objects_v2_xml(&xml).ok();
        assert_eq!(
            page.as_ref()
                .map(|page| page.next_continuation_token.as_deref()),
            next
        );
    }
}
