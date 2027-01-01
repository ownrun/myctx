//! How do we talk to S3?
//!
//! Never knows: What an object is for, or which file it belongs to.
//!
//! [`S3Client`] signs each request and sends it to one bucket. The caller names an object by its full key. A request that
//! failed for a moment is sent again. A part that comes as a stream, and the request that completes an upload, are sent
//! only once. A write with a condition is not sent again if S3 may have done it already. The caller then has to look
//! what happened, or try again. An answer that S3 may not give, such as another range than the one asked for, is an
//! error.
//!
//! [`MultipartObjectWriter`] sends an object of unknown size in parts. If it is dropped before the end, it deletes them in
//! the background.
//!
//! It uses the network, but no files. It logs a request that it sends again, an error of S3 that it cannot read, and
//! parts that it could not delete. The types of a login never show their value, and the header with the signature is
//! marked as sensitive. The message of an error is the one of the server.

mod answers;
mod byte_range;
mod client;
mod download;
mod error;
mod etag;
mod multipart_object_writer;
mod options;
mod signing;
mod xml;

pub use answers::CompletedPart;
pub use byte_range::ByteRange;
pub use client::S3Client;
pub use error::S3Error;
pub use etag::{ETag, PutCondition};
pub use multipart_object_writer::{MultipartObjectWriter, MultipartObjectWriterError};
pub use options::{
    S3AccessKeyId, S3Connection, S3Credentials, S3Limits, S3SecretAccessKey, S3SessionToken,
    S3SseMode,
};
