use std::sync::Arc;

use myctx_blobs::BlobStore;
use myctx_core::config::{Config, RuntimeSecrets};
use myctx_core::db::DbPools;
use myctx_files::multipart::MultipartUploadService;
use myctx_oauth::OAuthState;
use secrecy::SecretString;
use sqlx::postgres::PgPoolOptions;
use tokio::sync::Semaphore;

use crate::ConsoleState;

pub fn test_state(config: Config) -> anyhow::Result<ConsoleState> {
    myctx_sources::imap::install_default_crypto_provider();
    let config = Arc::new(config);
    let pool = PgPoolOptions::new().connect_lazy("postgres://myctx_mcp:pw@127.0.0.1/context")?;
    let pools = DbPools::from_pools(pool.clone(), pool, 5_000, 30_000);
    let transfer_semaphore = Arc::new(Semaphore::new(4));
    Ok(ConsoleState {
        oauth: Arc::new(OAuthState::new(config.clone(), pools.clone())?),
        sources: None,
        blobs: Arc::new(TestBlobStore(|| async { None })),
        multipart: Arc::new(MultipartUploadService::new(
            config.clone(),
            pools.clone(),
            None,
            transfer_semaphore.clone(),
        )),
        config,
        pools,
        transfer_semaphore,
    })
}

pub fn test_config() -> anyhow::Result<Config> {
    let toml = r#"
[server]
bind_addr = "127.0.0.1:8090"
public_base_url = "https://ctx.example.com"

[auth.provider]
id = "rauthy"
display_name = "Rauthy"
issuer = "https://id.ts.example.com/auth/v1"
internal_url = "http://127.0.0.1:8085"
client_id = "myctx-console"
registration = "group"
allowed_groups = ["myctx"]

[files]
blob_dir = "/tmp/myctx-routes-test-blobs"

[sources]
enabled = true
"#;
    let mut secrets = RuntimeSecrets::empty_for_db_url("postgres://myctx_mcp:pw@127.0.0.1/context");
    secrets.sources_key = Some(SecretString::from("0123456789abcdef".repeat(4)));
    Config::from_toml_and_secrets(toml, secrets)
}

pub struct TestBlobStore<F>(pub F);

impl<F, Fut> BlobStore for TestBlobStore<F>
where
    F: Fn() -> Fut + Send + Sync,
    Fut: Future<Output = Option<myctx_core::types::BlobMeta>> + Send + 'static,
{
    fn put(
        &self,
        _reader: std::pin::Pin<Box<dyn tokio::io::AsyncRead + Send>>,
        _max_bytes: u64,
    ) -> myctx_core::types::BoxFuture<
        '_,
        Result<myctx_core::types::BlobPutResult, myctx_core::types::BlobError>,
    > {
        Box::pin(async {
            Err(myctx_core::types::BlobError::Io(std::io::Error::other(
                "noop",
            )))
        })
    }

    fn open_range(
        &self,
        _blob_ref: &myctx_core::types::BlobRef,
        _start: u64,
        _end_inclusive: Option<u64>,
        _expected_external_size: Option<u64>,
        _expected_sha256: Option<&str>,
    ) -> myctx_core::types::BoxFuture<
        '_,
        Result<myctx_blobs::BlobRangeStream, myctx_core::types::BlobError>,
    > {
        Box::pin(async {
            Err(myctx_core::types::BlobError::Io(std::io::Error::other(
                "noop",
            )))
        })
    }

    fn stat(
        &self,
        _blob_ref: &myctx_core::types::BlobRef,
    ) -> myctx_core::types::BoxFuture<
        '_,
        Result<Option<myctx_core::types::BlobMeta>, myctx_core::types::BlobError>,
    > {
        let get = (self.0)();
        Box::pin(async move { Ok(get.await) })
    }

    fn delete(
        &self,
        _blob_ref: &myctx_core::types::BlobRef,
    ) -> myctx_core::types::BoxFuture<'_, Result<bool, myctx_core::types::BlobError>> {
        Box::pin(async { Ok(false) })
    }
}
