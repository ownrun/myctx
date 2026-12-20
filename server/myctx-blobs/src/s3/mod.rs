mod client;
mod qualify;
mod types;
mod xml;

#[cfg(test)]
mod tests;

pub use client::{S3Client, normalize_etag};
pub use qualify::{S3QualificationReport, run_s3_provider_qualification};
pub use types::{
    CompleteMultipartOutput, CompletedPart, ContentRangeHeader, DeleteObjectError,
    DeleteObjectsOutput, GetObjectOutput, HeadObjectOutput, ListObjectsV2Output,
    MAX_DELETE_OBJECTS_BATCH, PutCondition, PutObjectOutput, S3Error, S3ListedObject,
};
