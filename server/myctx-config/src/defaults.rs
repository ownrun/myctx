use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use crate::files::{
    DEFAULT_MAX_OPEN_UPLOADS_PER_USER, DEFAULT_MAX_PROXIED_CHUNKS_PER_PART,
    DEFAULT_MULTIPART_CHUNKS_PER_PART, DEFAULT_MULTIPART_SESSION_TTL,
    DEFAULT_S3_PROVIDER_MAX_OBJECT_BYTES, DEFAULT_S3_PROVIDER_MAX_PART_BYTES,
    DEFAULT_UPLOAD_CUTOFF_BYTES,
};
use crate::limits::{
    BlobBytes, ChunksPerPart, ConcurrentRequests, ConcurrentTransfers, ConnectedAccountsPerUser,
    DirectUploadBytes, DownloadTtl, EligibilityRecheckTtl, FreshAuthTtl, InitialMessages,
    MessageBytes, MultipartSessionTtl, OpenLinks, OpenUploads, PollInterval, PoolConnections,
    RequestTimeout, SessionAbsoluteTtl, SessionIdleTtl, StatementTimeout, UploadCutoff, UploadTtl,
    WorkerPollInterval, unwrap_in_const,
};

pub fn default_true() -> bool {
    true
}

pub fn default_bind_addr() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 8090))
}
pub fn default_db_max_connections() -> PoolConnections {
    const { unwrap_in_const(&PoolConnections::try_new(8)) }
}
pub fn default_db_file_pool_connections() -> PoolConnections {
    const { unwrap_in_const(&PoolConnections::try_new(2)) }
}
pub fn default_db_statement_timeout() -> StatementTimeout {
    const { unwrap_in_const(&StatementTimeout::try_new(Duration::from_secs(10))) }
}
pub fn default_db_file_statement_timeout() -> StatementTimeout {
    const { unwrap_in_const(&StatementTimeout::try_new(Duration::from_secs(30))) }
}
pub fn default_mcp_max_concurrent() -> ConcurrentRequests {
    const { unwrap_in_const(&ConcurrentRequests::try_new(16)) }
}
pub fn default_mcp_max_request_body_bytes() -> usize {
    2 * 1024 * 1024
}
pub fn default_mcp_request_timeout() -> RequestTimeout {
    const { unwrap_in_const(&RequestTimeout::try_new(Duration::from_secs(30))) }
}
pub fn default_file_request_timeout() -> RequestTimeout {
    const { unwrap_in_const(&RequestTimeout::try_new(Duration::from_secs(120))) }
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
pub fn default_session_idle_ttl() -> SessionIdleTtl {
    const { unwrap_in_const(&SessionIdleTtl::try_new(Duration::from_secs(604_800))) }
}
pub fn default_session_absolute_ttl() -> SessionAbsoluteTtl {
    const { unwrap_in_const(&SessionAbsoluteTtl::try_new(Duration::from_secs(2_592_000))) }
}
pub fn default_session_eligibility_recheck_ttl() -> EligibilityRecheckTtl {
    const { unwrap_in_const(&EligibilityRecheckTtl::try_new(Duration::from_secs(86_400))) }
}
pub fn default_session_fresh_auth_ttl() -> FreshAuthTtl {
    const { unwrap_in_const(&FreshAuthTtl::try_new(Duration::from_secs(600))) }
}
pub fn default_blob_dir() -> PathBuf {
    PathBuf::from("/var/lib/myctx/blobs")
}
pub fn default_max_blob_bytes() -> BlobBytes {
    const { unwrap_in_const(&BlobBytes::try_new(99_614_720)) }
}
pub fn default_max_direct_upload_bytes() -> DirectUploadBytes {
    const { unwrap_in_const(&DirectUploadBytes::try_new(1_048_576)) }
}
pub fn default_download_ttl() -> DownloadTtl {
    const { unwrap_in_const(&DownloadTtl::try_new(Duration::from_secs(300))) }
}
pub fn default_upload_ttl() -> UploadTtl {
    const { unwrap_in_const(&UploadTtl::try_new(Duration::from_secs(600))) }
}
/// A phone photo. As base64 it is a third larger, and chat apps refuse images above 10 MB.
pub fn default_max_inline_image_bytes() -> usize {
    4_194_304
}
pub fn default_max_concurrent_transfers() -> ConcurrentTransfers {
    const { unwrap_in_const(&ConcurrentTransfers::try_new(16)) }
}
pub fn default_allow_inline_images() -> bool {
    true
}
pub fn default_max_capabilities() -> OpenLinks {
    const { unwrap_in_const(&OpenLinks::try_new(10_000)) }
}
pub fn default_connectors_poll_interval() -> PollInterval {
    const { unwrap_in_const(&PollInterval::try_new(Duration::from_secs(300))) }
}
pub fn default_worker_poll_interval() -> WorkerPollInterval {
    const { unwrap_in_const(&WorkerPollInterval::try_new(Duration::from_secs(2))) }
}
pub fn default_connectors_max_message_bytes() -> MessageBytes {
    const { unwrap_in_const(&MessageBytes::try_new(26_214_400)) }
}
pub fn default_connectors_max_initial_messages() -> InitialMessages {
    const { unwrap_in_const(&InitialMessages::try_new(50)) }
}
pub fn default_connectors_max_connected_accounts_per_user() -> ConnectedAccountsPerUser {
    const { unwrap_in_const(&ConnectedAccountsPerUser::try_new(10)) }
}

pub fn default_upload_cutoff_bytes() -> UploadCutoff {
    DEFAULT_UPLOAD_CUTOFF_BYTES
}
pub fn default_multipart_chunks_per_part() -> ChunksPerPart {
    DEFAULT_MULTIPART_CHUNKS_PER_PART
}
pub fn default_max_proxied_chunks_per_part() -> ChunksPerPart {
    DEFAULT_MAX_PROXIED_CHUNKS_PER_PART
}
pub fn default_multipart_session_ttl() -> MultipartSessionTtl {
    DEFAULT_MULTIPART_SESSION_TTL
}
pub fn default_max_open_uploads_per_user() -> OpenUploads {
    DEFAULT_MAX_OPEN_UPLOADS_PER_USER
}
pub fn default_s3_provider_max_part_bytes() -> u64 {
    DEFAULT_S3_PROVIDER_MAX_PART_BYTES.into_inner()
}
pub fn default_s3_provider_max_object_bytes() -> u64 {
    DEFAULT_S3_PROVIDER_MAX_OBJECT_BYTES
}
