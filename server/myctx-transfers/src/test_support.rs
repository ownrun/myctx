use std::sync::Arc;
use std::time::Duration;

use myctx_blobs::{BlobStore, LocalPlaintextBlobStore, test_helpers::TestTempDir};
use myctx_db::db::DbPools;
use myctx_types::{BlobPutResult, BlobRef, Sha256Hex};
use sqlx::postgres::PgPoolOptions;

use crate::download::StoredFile;
use crate::options::FileOptions;
use crate::{FilesState, Staged};

pub struct LocalFiles {
    pub state: Arc<FilesState>,
    pub blobs: Arc<LocalPlaintextBlobStore>,
    _root: TestTempDir,
}

/// As if the database had said that a file has these contents.
pub fn stored_file(
    store: Arc<dyn BlobStore>,
    put: &BlobPutResult,
    size_bytes: Option<i64>,
) -> StoredFile {
    StoredFile::new(
        "scan.pdf".into(),
        "application/pdf".into(),
        store,
        put.blob_ref.clone(),
        size_bytes,
        put.sha256_hex.to_string(),
    )
}

/// As if a store had just written these contents.
pub fn staged(checksum: Sha256Hex, size_bytes: u64) -> Staged {
    Staged(BlobPutResult {
        blob_ref: BlobRef::LocalSha256(checksum.clone()),
        sha256_hex: checksum,
        size_bytes,
        stored_size_bytes: None,
    })
}

/// Small limits, each with another value.
pub fn test_options() -> FileOptions {
    FileOptions {
        max_blob_bytes: 1_048_576,
        max_direct_upload_bytes: 524_288,
        download_ttl: Duration::from_mins(5),
        upload_ttl: Duration::from_mins(10),
        max_capabilities: 100,
        max_concurrent_transfers: 1,
        upload_cutoff_bytes: 262_144,
        max_proxied_chunks_per_part: 64,
        multipart_session_ttl: Duration::from_hours(24),
        max_open_uploads_per_user: 8,
        multipart_strict_mime_allowlist: false,
    }
}

pub fn local_files() -> anyhow::Result<LocalFiles> {
    let root = TestTempDir::uncreated("routes-test");
    let main_pool =
        PgPoolOptions::new().connect_lazy("postgres://myctx_mcp:pw@127.0.0.1:5432/context")?;
    let file_pool =
        PgPoolOptions::new().connect_lazy("postgres://myctx_mcp:pw@127.0.0.1:5432/context")?;
    let pools = DbPools::from_pools(
        main_pool,
        file_pool,
        Duration::from_secs(10),
        Duration::from_secs(30),
    );
    let local_blobs = Arc::new(LocalPlaintextBlobStore::open(root.path().to_path_buf())?);
    let blobs: Arc<dyn BlobStore> = local_blobs.clone();
    let state = Arc::new(FilesState::new(Arc::new(test_options()), pools, blobs));
    Ok(LocalFiles {
        state,
        blobs: local_blobs,
        _root: root,
    })
}
