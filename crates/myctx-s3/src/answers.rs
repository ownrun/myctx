//! What S3 answers to each request. The contents of an object are in `download`.

use std::time::SystemTime;

/// Output of `PutObject`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PutObjectOutput {
    pub etag: String,
}

/// Output of `HeadObject`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadObjectOutput {
    pub content_length: u64,
    pub etag: Option<String>,
}

/// Completed part descriptor `(PartNumber, ETag)` for `CompleteMultipartUpload`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletedPart {
    pub part_number: u32,
    pub etag: String,
}

/// Output of `CompleteMultipartUpload`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompleteMultipartOutput {
    pub etag: String,
}

/// Single object entry returned by `ListObjectsV2`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S3ListedObject {
    pub key: String,
    pub size: u64,
    pub last_modified: SystemTime,
}

/// Single page returned by `ListObjectsV2`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListObjectsV2Output {
    pub objects: Vec<S3ListedObject>,
    /// `None` on the last page.
    pub next_continuation_token: Option<String>,
}

/// Per-key error reported inside `<DeleteResult><Error>` for `DeleteObjects`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeleteObjectError {
    pub key: String,
    pub code: String,
    pub message: String,
}

/// Output of `DeleteObjects` including any partial `<Error>` entries.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeleteObjectsOutput {
    pub deleted: Vec<String>,
    pub errors: Vec<DeleteObjectError>,
}
