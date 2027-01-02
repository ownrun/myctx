//! Where S3 is, how to log in there, and what it accepts.

use std::num::{NonZeroU32, NonZeroUsize};
use std::time::Duration;

use myctx_secret::SecretText;
use myctx_types::{S3Bucket, S3Region};
use nutype::nutype;
use url::Url;

/// Whether S3 is asked to encrypt the objects again on its side.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum S3SseMode {
    None,
    Aes256,
}

/// What a provider accepts. For a provider with other limits, change them in [`S3Connection`]. The caller can have
/// stricter limits of its own.
///
/// [`S3Client`](crate::S3Client) divides a list of deletions by itself. The other limits are for the caller, who divides
/// an object into parts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct S3Limits {
    /// Parts of one object.
    pub max_parts: NonZeroU32,
    /// Of each part, except the last one.
    pub min_part_bytes: u64,
    pub max_part_bytes: u64,
    pub max_object_bytes: u64,
    /// Objects that one request can delete.
    pub max_deletions: NonZeroUsize,
}

impl S3Limits {
    /// Fits Amazon S3 and Cloudflare R2. The largest sizes are those of R2, which are a little smaller.
    pub const DEFAULT: Self = Self {
        max_parts: match NonZeroU32::new(10_000) {
            Some(parts) => parts,
            None => NonZeroU32::MIN,
        },
        min_part_bytes: 5 << 20,
        max_part_bytes: (5 << 30) - (5 << 20),
        max_object_bytes: (5 << 40) - (5 << 30),
        max_deletions: match NonZeroUsize::new(1000) {
            Some(deletions) => deletions,
            None => NonZeroUsize::MIN,
        },
    };
}

/// Which bucket it is, and how to reach it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S3Connection {
    pub endpoint: Url,
    pub region: S3Region,
    pub bucket: S3Bucket,
    pub path_style: bool,
    pub sse: S3SseMode,
    pub request_timeout: Duration,
    pub connect_timeout: Duration,
    pub limits: S3Limits,
}

#[nutype(derive(Debug, Clone, AsRef))]
pub struct S3AccessKeyId(SecretText);

#[nutype(derive(Debug, Clone, AsRef))]
pub struct S3SecretAccessKey(SecretText);

/// Only a login that ends by itself has one.
#[nutype(derive(Debug, Clone, AsRef))]
pub struct S3SessionToken(SecretText);

#[derive(Debug, Clone)]
pub struct S3Credentials {
    pub access_key_id: S3AccessKeyId,
    pub secret_access_key: S3SecretAccessKey,
    pub session_token: Option<S3SessionToken>,
}
