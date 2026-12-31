mod client;
mod types;
mod xml;

pub use client::S3Client;
pub use types::{
    ByteRange, CompletedPart, MAX_DELETE_OBJECTS_BATCH, MAX_UPLOAD_PARTS, PutCondition, S3Error,
};
