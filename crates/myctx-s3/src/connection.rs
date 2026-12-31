use std::time::Duration;

use myctx_secret::SecretText;
use myctx_types::{S3Bucket, S3Region};
use nutype::nutype;
use url::Url;

/// Whether S3 is asked to encrypt the objects again on its side.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum S3SseMode {
    None,
    Aes256,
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
