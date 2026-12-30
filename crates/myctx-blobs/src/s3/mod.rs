mod client;
mod types;
mod xml;

#[cfg(test)]
pub(crate) mod tests;

pub use client::S3Client;
pub use types::{CompletedPart, MAX_DELETE_OBJECTS_BATCH, MAX_UPLOAD_PARTS, PutCondition, S3Error};
