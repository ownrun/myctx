//! Does a folder or an S3 provider do what a store needs?

mod local;
mod s3;

pub use local::{LocalQualifyCheck, LocalQualifyReport, qualify_local_store};
pub use s3::{S3QualifyReport, qualify_s3_store};
