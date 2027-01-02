use std::sync::Arc;
use std::time::Duration;

use myctx_blobs::LocalPlaintextBlobStore;
use myctx_database::Database;
use myctx_database::db::DbPools;
use myctx_sealing::Keys;
use myctx_test_basics::TestTempDir;
use sqlx::postgres::PgPoolOptions;

use crate::options::FileOptions;
use crate::{FileStore, FileTransfers};

pub struct LocalFiles {
    pub transfers: Arc<FileTransfers>,
    _root: TestTempDir,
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
        max_part_bytes: 64 << 20,
        multipart_session_ttl: Duration::from_hours(24),
        max_open_uploads_per_user: 8,
        multipart_strict_mime_allowlist: false,
    }
}

/// They connect only when somebody asks.
pub fn lazy_pools() -> anyhow::Result<DbPools> {
    let main_pool =
        PgPoolOptions::new().connect_lazy("postgres://myctx_runtime:pw@127.0.0.1:5432/context")?;
    let file_pool =
        PgPoolOptions::new().connect_lazy("postgres://myctx_runtime:pw@127.0.0.1:5432/context")?;
    Ok(DbPools::from_pools(
        main_pool,
        file_pool,
        Duration::from_secs(10),
        Duration::from_secs(30),
    ))
}

pub fn local_files() -> anyhow::Result<LocalFiles> {
    let root = TestTempDir::uncreated("transfers-test");
    let pools = lazy_pools()?;
    let blobs = Arc::new(LocalPlaintextBlobStore::open(root.path().to_path_buf())?);
    let transfers = Arc::new(FileTransfers::new(
        Arc::new(test_options()),
        Database::new(pools.clone(), Keys::default(), 3),
        pools,
        Keys::default(),
        FileStore::new(blobs),
    ));
    Ok(LocalFiles {
        transfers,
        _root: root,
    })
}
