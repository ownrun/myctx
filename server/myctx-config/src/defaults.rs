use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use crate::files::{
    DEFAULT_MAX_OPEN_UPLOADS_PER_USER, DEFAULT_MAX_PROXIED_CHUNKS_PER_PART,
    DEFAULT_MULTIPART_CHUNKS_PER_PART, DEFAULT_MULTIPART_SESSION_TTL, DEFAULT_S3_CONNECT_TIMEOUT,
    DEFAULT_S3_PROVIDER_MAX_OBJECT_BYTES, DEFAULT_S3_PROVIDER_MAX_PART_BYTES,
    DEFAULT_S3_REQUEST_TIMEOUT, DEFAULT_UPLOAD_CUTOFF_BYTES,
};

pub fn default_true() -> bool {
    true
}

pub fn default_bind_addr() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 8090))
}
pub fn default_db_max_connections() -> u32 {
    8
}
pub fn default_db_file_pool_connections() -> u32 {
    2
}
pub fn default_db_statement_timeout() -> Duration {
    Duration::from_secs(10)
}
pub fn default_db_file_statement_timeout() -> Duration {
    Duration::from_secs(30)
}
pub fn default_mcp_max_concurrent() -> usize {
    16
}
pub fn default_mcp_max_request_body_bytes() -> usize {
    2 * 1024 * 1024
}
pub fn default_mcp_request_timeout() -> Duration {
    Duration::from_secs(30)
}
pub fn default_file_request_timeout() -> Duration {
    Duration::from_secs(120)
}
pub fn default_trash_days() -> u16 {
    30
}
pub fn default_oidc_display_name() -> String {
    "SSO".to_string()
}
pub fn default_oidc_scopes() -> Vec<String> {
    vec![
        "openid".to_string(),
        "profile".to_string(),
        "email".to_string(),
    ]
}
pub fn default_oidc_groups_claim() -> String {
    "groups".to_string()
}
pub fn default_external_as_scopes_supported() -> Vec<String> {
    vec!["context:read".to_string(), "context:write".to_string()]
}
pub fn default_external_as_required_scopes() -> Vec<String> {
    vec!["context:read".to_string()]
}
pub fn default_session_idle_ttl() -> Duration {
    Duration::from_secs(604_800)
}
pub fn default_session_absolute_ttl() -> Duration {
    Duration::from_secs(2_592_000)
}
pub fn default_session_eligibility_recheck_ttl() -> Duration {
    Duration::from_secs(86_400)
}
pub fn default_session_fresh_auth_ttl() -> Duration {
    Duration::from_secs(600)
}
pub fn default_blob_dir() -> PathBuf {
    PathBuf::from("/var/lib/myctx/blobs")
}
pub fn default_max_blob_bytes() -> u64 {
    99_614_720
}
pub fn default_max_direct_upload_bytes() -> usize {
    1_048_576
}
pub fn default_download_ttl() -> Duration {
    Duration::from_secs(300)
}
pub fn default_upload_ttl() -> Duration {
    Duration::from_secs(600)
}
/// A phone photo. As base64 it is a third larger, and chat apps refuse images above 10 MB.
pub fn default_max_inline_image_bytes() -> usize {
    4_194_304
}
pub fn default_max_concurrent_transfers() -> usize {
    16
}
pub fn default_allow_inline_images() -> bool {
    true
}
pub fn default_max_capabilities() -> usize {
    10_000
}
pub fn default_sources_poll_tick() -> Duration {
    Duration::from_secs(30)
}
pub fn default_sources_poll_interval() -> Duration {
    Duration::from_secs(300)
}
pub fn default_sources_max_message_bytes() -> usize {
    26_214_400
}
pub fn default_sources_max_initial_messages() -> u32 {
    50
}
pub fn default_sources_max_sources_per_user() -> usize {
    10
}

pub fn default_upload_cutoff_bytes() -> u64 {
    DEFAULT_UPLOAD_CUTOFF_BYTES
}
pub fn default_multipart_chunks_per_part() -> u32 {
    DEFAULT_MULTIPART_CHUNKS_PER_PART
}
pub fn default_max_proxied_chunks_per_part() -> u32 {
    DEFAULT_MAX_PROXIED_CHUNKS_PER_PART
}
pub fn default_multipart_session_ttl() -> Duration {
    DEFAULT_MULTIPART_SESSION_TTL
}
pub fn default_max_open_uploads_per_user() -> usize {
    DEFAULT_MAX_OPEN_UPLOADS_PER_USER
}
pub fn default_s3_provider_max_part_bytes() -> u64 {
    DEFAULT_S3_PROVIDER_MAX_PART_BYTES
}
pub fn default_s3_provider_max_object_bytes() -> u64 {
    DEFAULT_S3_PROVIDER_MAX_OBJECT_BYTES
}
pub fn default_s3_request_timeout() -> Duration {
    DEFAULT_S3_REQUEST_TIMEOUT
}
pub fn default_s3_connect_timeout() -> Duration {
    DEFAULT_S3_CONNECT_TIMEOUT
}
