//! Does a folder or an S3 provider do what a store needs?

mod local;
mod s3;

pub use local::{LocalQualifyCheck, LocalQualifyReport, run_local_filesystem_qualification};
pub use s3::{S3QualificationReport, run_s3_provider_qualification};
