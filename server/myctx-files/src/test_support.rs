use std::sync::Arc;

use myctx_blobs::{BlobStore, LocalFsBlobStore, test_helpers::TestTempDir};
use myctx_core::config::{Config, RuntimeSecrets};
use myctx_core::db::DbPools;
use myctx_core::types::CapabilityStore;
use sqlx::postgres::PgPoolOptions;

use crate::{FilesState, InMemoryCapabilityStore};

pub struct LocalFiles {
    pub state: Arc<FilesState>,
    pub blobs: Arc<LocalFsBlobStore>,
    _root: TestTempDir,
}

pub fn local_files() -> anyhow::Result<LocalFiles> {
    let root = TestTempDir::uncreated("routes-test");
    let toml = format!(
        r#"
[server]
allow_secrets = true
bind_addr = "127.0.0.1:8090"
public_base_url = "https://ctx.example.com"

[auth.provider]
id = "rauthy"
display_name = "Rauthy"
issuer = "https://id.ts.example.com/auth/v1"
client_id = "myctx-console"

[auth.external_as]
provider = "rauthy"
scopes_supported = ["context:read", "context:write", "vault:read", "vault:write"]
required_scopes = ["context:read"]

[files]
blob_dir = "{}"
max_blob_bytes = 1048576
max_concurrent_transfers = 1
"#,
        root.path().display()
    );
    let secrets =
        RuntimeSecrets::empty_for_db_url("postgres://myctx_mcp:pw@127.0.0.1:5432/context");
    let config = Arc::new(Config::from_toml_and_secrets(&toml, secrets)?);
    let main_pool =
        PgPoolOptions::new().connect_lazy("postgres://myctx_mcp:pw@127.0.0.1:5432/context")?;
    let file_pool =
        PgPoolOptions::new().connect_lazy("postgres://myctx_mcp:pw@127.0.0.1:5432/context")?;
    let pools = DbPools::from_pools(main_pool, file_pool, 10_000, 30_000);
    let caps: Arc<dyn CapabilityStore> =
        Arc::new(InMemoryCapabilityStore::from_config(&config.files));
    let local_blobs = Arc::new(LocalFsBlobStore::open(root.path().to_path_buf())?);
    let blobs: Arc<dyn BlobStore> = local_blobs.clone();
    let state = Arc::new(FilesState::new(config, pools, caps, blobs));
    Ok(LocalFiles {
        state,
        blobs: local_blobs,
        _root: root,
    })
}
