mod client;
mod qualify;
mod types;
mod xml;

#[cfg(test)]
pub(crate) mod tests;

pub use client::S3Client;
pub use qualify::{S3QualificationReport, run_s3_provider_qualification};
pub use types::{CompletedPart, MAX_DELETE_OBJECTS_BATCH, MAX_UPLOAD_PARTS, PutCondition, S3Error};
