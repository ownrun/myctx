//! What file transfers need to know. The caller reads its settings, checks them and fills in this type.

use std::time::Duration;

use myctx_blobs::LCB2_CHUNK_BYTES;

#[derive(Debug, Clone)]
pub struct FileOptions {
    /// The limit for one file.
    pub max_blob_bytes: u64,
    /// The limit for a file that comes inside one request of an assistant.
    pub max_direct_upload_bytes: usize,
    /// How long a download link works.
    pub download_ttl: Duration,
    /// How long an upload link works.
    pub upload_ttl: Duration,
    /// Links that can be open at once, for everybody together.
    pub max_capabilities: usize,
    /// Uploads and downloads that this server handles at once. Zero counts as one.
    pub max_concurrent_transfers: usize,
    /// Up to this size a browser sends a file in one request, unless the S3 store has a limit of its own.
    pub upload_cutoff_bytes: u64,
    /// Encrypted chunks in one part of an upload in parts.
    pub max_proxied_chunks_per_part: u32,
    /// How long an upload in parts can go on.
    pub multipart_session_ttl: Duration,
    /// Uploads in parts that one person can have open.
    pub max_open_uploads_per_user: usize,
    /// Refuse a file whose contents show no type that is on the list.
    pub multipart_strict_mime_allowlist: bool,
}

impl FileOptions {
    /// How many bytes of the file one part can have.
    pub fn max_proxied_plaintext_part_bytes(&self) -> u64 {
        u64::from(self.max_proxied_chunks_per_part) * LCB2_CHUNK_BYTES
    }
}
