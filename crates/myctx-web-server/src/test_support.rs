use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use myctx_blobs::{BlobStore, LocalPlaintextBlobStore};
use myctx_connector_host::options::SyncOptions;
use myctx_connector_host::{Connections, Connectors};
use myctx_connector_imap::{LiveImapTransport, MailConnector};
use myctx_connector_paperless::PaperlessConnector;
use myctx_database::db::DbPools;
use myctx_database::{Caller, Database};
use myctx_identity::OAuthState;
use myctx_identity::options::{ExternalAsOptions, OAuthOptions, ProviderOptions, SessionOptions};
use myctx_oidc::{ClientAuthMethod, ClientOptions};
use myctx_sealing::Keys;
use myctx_search::Search;
use myctx_test_basics::TestTempDir;
use myctx_test_database::{begin_role_tx, isolated};
use myctx_transfers::download::StoredFile;
use myctx_transfers::options::FileOptions;
use myctx_transfers::{FileStore, FileTransfers};
use myctx_types::{
    BlobPutResult, EffectiveScopes, OidcIssuer, OidcProviderId, ProviderRegistrationMode, UserId,
    VersionUuid,
};
use sqlx::postgres::PgPoolOptions;

use crate::ConsoleState;
use crate::options::{self, ConnectedAccountDefaults, HttpOptions, SignInProvider};

pub fn test_provider(id: &str, issuer: &str) -> anyhow::Result<ProviderOptions> {
    Ok(ProviderOptions {
        client: ClientOptions {
            id: OidcProviderId::try_new(id)?,
            issuer: OidcIssuer::try_new(issuer)?,
            client_id: "myctx-console".to_owned(),
            client_auth: ClientAuthMethod::None,
            client_secret: None,
            scopes: ["openid", "profile", "email"].map(str::to_owned).into(),
            internal_url: None,
            forward_public_host: false,
            introspection: None,
        },
        display_name: "Rauthy".to_owned(),
        registration: ProviderRegistrationMode::InviteOnly,
        groups_claim: "groups".to_owned(),
        allowed_groups: Vec::new(),
        backchannel_logout: false,
        rp_initiated_logout: false,
    })
}

/// The first provider also issues the tokens of assistants.
pub fn test_oauth_options(public_base_url: &str, providers: Vec<ProviderOptions>) -> OAuthOptions {
    OAuthOptions {
        public_base_url: public_base_url.to_owned(),
        mcp_resource: format!("{public_base_url}/mcp"),
        external_as: ExternalAsOptions {
            provider_id: providers[0].client.id.clone(),
            required_scopes: vec!["context:read".to_owned()],
            default_scopes: EffectiveScopes::default(),
        },
        providers,
        sessions: SessionOptions {
            idle_ttl: Duration::from_hours(1),
            absolute_ttl: Duration::from_hours(25),
            eligibility_recheck_ttl: Duration::from_mins(10),
            fresh_auth_ttl: Duration::from_mins(7),
        },
    }
}

/// The same settings for the routes. No other value here is the default.
pub fn test_options(oauth: &OAuthOptions) -> HttpOptions {
    HttpOptions {
        public_base_url: oauth.public_base_url.clone(),
        mcp_resource: oauth.mcp_resource.clone(),
        mcp_allowed_origins: Vec::new(),
        mcp_max_concurrent: 5,
        mcp_request_timeout: Duration::from_secs(21),
        public_tool_list: false,
        providers: oauth
            .providers
            .iter()
            .map(|provider| SignInProvider {
                id: provider.client.id.clone(),
                display_name: provider.display_name.clone(),
                issuer: provider.client.issuer.clone(),
                registration: provider.registration,
            })
            .collect(),
        external_as: options::ExternalAsOptions {
            issuer: oauth.providers[0].client.issuer.clone(),
            scopes_supported: ["openid", "context:read", "context:write"]
                .map(str::to_owned)
                .into(),
            required_scopes: oauth.external_as.required_scopes.clone(),
        },
        session_absolute_ttl: oauth.sessions.absolute_ttl,
        fresh_auth_ttl: oauth.sessions.fresh_auth_ttl,
        max_save_request_bytes: 100_000,
        file_request_timeout: Duration::from_secs(20),
        trash_days: 3,
        connected_account_defaults: ConnectedAccountDefaults {
            max_initial_messages: 40,
            poll_interval: Duration::from_mins(7),
        },
    }
}

pub const TEST_DB_URL: &str = "postgres://myctx_runtime:pw@127.0.0.1/context";

pub fn test_state() -> anyhow::Result<ConsoleState> {
    let mut provider = ProviderOptions {
        registration: ProviderRegistrationMode::Group,
        allowed_groups: vec!["myctx".to_owned()],
        ..test_provider("rauthy", "https://id.ts.example.com/auth/v1")?
    };
    provider.client.internal_url = Some("http://127.0.0.1:8085".parse()?);
    test_state_with(
        test_oauth_options("https://ctx.example.com", vec![provider]),
        TEST_DB_URL,
    )
}

pub fn lazy_pools(db_url: &str) -> anyhow::Result<DbPools> {
    let pool = PgPoolOptions::new().connect_lazy(db_url)?;
    Ok(DbPools::from_pools(
        pool.clone(),
        pool,
        Duration::from_secs(5),
        Duration::from_secs(30),
    ))
}

pub fn test_connected_accounts() -> Connectors {
    Connectors::new([Arc::new(PaperlessConnector) as _])
        .with_mail(MailConnector::new(Arc::new(LiveImapTransport)))
}

/// Connections that only check settings. They need no database.
pub fn test_connections() -> anyhow::Result<Connections> {
    let pools = lazy_pools(TEST_DB_URL)?;
    Ok(Connections::new(
        Database::new(pools.clone(), Keys::default(), 3),
        pools,
        Keys::default(),
        test_connected_accounts(),
    ))
}

pub fn test_state_with(oauth: OAuthOptions, db_url: &str) -> anyhow::Result<ConsoleState> {
    let pools = lazy_pools(db_url)?;
    let database = Database::new(pools.clone(), Keys::default(), 3);
    Ok(ConsoleState {
        options: Arc::new(test_options(&oauth)),
        oauth: Arc::new(OAuthState::new(oauth, pools.clone())?),
        search: Search::new(Arc::default(), database.clone()),
        database: database.clone(),
        connections: Connections::new(
            database,
            pools.clone(),
            Keys::default(),
            test_connected_accounts(),
        ),
        connected_accounts: None,
        transfers: Arc::new(FileTransfers::new(
            Arc::new(test_file_options()),
            Database::new(pools.clone(), Keys::default(), 3),
            pools,
            Keys::default(),
            test_file_store(),
        )),
    })
}

pub fn test_sync_options() -> SyncOptions {
    SyncOptions {
        max_message_bytes: 100_000,
        max_blob_bytes: 1_000_000,
        max_connected_accounts_per_user: 2,
        allowed_private_hosts: Vec::new(),
    }
}

/// Small limits, each with another value.
pub fn test_file_options() -> FileOptions {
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

/// Transfers and a store in a temporary folder. They need no database.
pub struct LocalFiles {
    pub transfers: FileTransfers,
    pub blobs: Arc<LocalPlaintextBlobStore>,
    _root: TestTempDir,
}

pub fn local_files() -> anyhow::Result<LocalFiles> {
    let root = TestTempDir::uncreated("routes-test");
    let blobs = Arc::new(LocalPlaintextBlobStore::open(root.path().to_path_buf())?);
    let pools = lazy_pools(TEST_DB_URL)?;
    Ok(LocalFiles {
        transfers: FileTransfers::new(
            Arc::new(test_file_options()),
            Database::new(pools.clone(), Keys::default(), 3),
            pools,
            Keys::default(),
            FileStore::new(blobs.clone()),
        ),
        blobs,
        _root: root,
    })
}

/// Saves files with contents that `store` already has, and finds them again. Only `myctx-transfers` makes a
/// `StoredFile`, and only of what the database says, so this needs PostgreSQL. The result does not. The same contents
/// can have another size in each file.
pub async fn stored_files<const N: usize>(
    store: Arc<dyn BlobStore>,
    contents: [(&BlobPutResult, Option<i64>); N],
) -> anyhow::Result<[StoredFile; N]> {
    let mut found = Vec::new();
    isolated(async |db| {
        db.prepare().await?;
        let alice = db.create_user("alice").await?;
        let timeout = Duration::from_secs(30);
        let pools = DbPools::from_pools(db.admin.clone(), db.admin.clone(), timeout, timeout);
        #[expect(clippy::disallowed_methods, reason = "a caller of the test")]
        let caller = Caller::new(
            UserId::from_non_nil(alice)?,
            EffectiveScopes::console_full(),
            "test",
        );
        let transfers = FileTransfers::new(
            Arc::new(test_file_options()),
            Database::new(pools.clone(), Keys::default(), 3),
            pools,
            Keys::default(),
            FileStore::new(store),
        );
        for (put, size_bytes) in contents {
            // Without the function for uploads, because only old rows lack a size.
            sqlx::query(
                "INSERT INTO context.blobs (sha256, size_bytes, uri) VALUES ($1, $2, $3)
                 ON CONFLICT (sha256) DO UPDATE SET size_bytes = excluded.size_bytes",
            )
            .bind(put.sha256_hex.as_str())
            .bind(size_bytes)
            .bind(put.blob_ref.to_string())
            .execute(&db.admin)
            .await?;
            let version = VersionUuid::now_v7();
            let mut tx = begin_role_tx(&db.admin, "myctx_request", alice).await?;
            sqlx::query(
                "SELECT context.add_record('file', 'alice', 'scan.pdf', p_mime => 'application/pdf',
                                           p_checksum => $1, p_version => $2)",
            )
            .bind(put.sha256_hex.as_str())
            .bind(version.as_uuid())
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            let file = transfers.find_contents(&caller, version).await?;
            found.push(file.context("the file was not found")?);
        }
        Ok(())
    })
    .await?;
    found.try_into().ok().context("a file is missing")
}

pub(super) fn test_file_store() -> FileStore {
    FileStore::new(Arc::new(TestBlobStore))
}

/// Has no files and saves none.
struct TestBlobStore;

impl BlobStore for TestBlobStore {
    fn put(
        &self,
        _reader: std::pin::Pin<Box<dyn tokio::io::AsyncRead + Send>>,
        _max_bytes: u64,
    ) -> myctx_types::BoxFuture<'_, Result<myctx_types::BlobPutResult, myctx_types::BlobError>>
    {
        Box::pin(async { Err(myctx_types::BlobError::Io(std::io::Error::other("noop"))) })
    }

    fn open_range(
        &self,
        _blob_ref: &myctx_types::BlobRef,
        _start: u64,
        _end_inclusive: Option<u64>,
        _expected_external_size: Option<u64>,
        _expected_sha256: &myctx_types::Sha256Hex,
    ) -> myctx_types::BoxFuture<'_, Result<myctx_blobs::BlobRangeStream, myctx_types::BlobError>>
    {
        Box::pin(async { Err(myctx_types::BlobError::Io(std::io::Error::other("noop"))) })
    }

    fn size(
        &self,
        _blob_ref: &myctx_types::BlobRef,
    ) -> myctx_types::BoxFuture<'_, Result<Option<u64>, myctx_types::BlobError>> {
        Box::pin(async { Ok(None) })
    }

    fn delete(
        &self,
        _blob_ref: &myctx_types::BlobRef,
    ) -> myctx_types::BoxFuture<'_, Result<bool, myctx_types::BlobError>> {
        Box::pin(async { Ok(false) })
    }
}
