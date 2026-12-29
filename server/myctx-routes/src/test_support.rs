use std::sync::Arc;
use std::time::Duration;

use myctx_access::Access;
use myctx_auth::options::{
    ClientAuthMethod, ExternalAsOptions, OAuthOptions, ProviderOptions, SessionOptions,
};
use myctx_auth::{OAuthState, SignIns};
use myctx_blobs::BlobStore;
use myctx_db::db::DbPools;
use myctx_plugin_imap::{LiveImapTransport, MailPlugin};
use myctx_plugin_paperless::{LivePaperlessTransport, PaperlessPlugin};
use myctx_plugins::options::SyncOptions;
use myctx_plugins::{Connections, Plugins};
use myctx_records::Records;
use myctx_requests::Requests;
use myctx_search::Search;
use myctx_transfers::FileTransfers;
use myctx_types::{EffectiveScopes, OidcIssuer, OidcProviderId, ProviderRegistrationMode};
use sqlx::postgres::PgPoolOptions;

use crate::ConsoleState;
use crate::options::{self, HttpOptions, PluginDefaults, SignInProvider};

pub fn test_provider(id: &str, issuer: &str) -> anyhow::Result<ProviderOptions> {
    Ok(ProviderOptions {
        id: OidcProviderId::try_new(id)?,
        display_name: "Rauthy".to_owned(),
        issuer: OidcIssuer::try_new(issuer)?,
        client_id: "myctx-console".to_owned(),
        client_auth: ClientAuthMethod::None,
        client_secret: None,
        scopes: ["openid", "profile", "email"].map(str::to_owned).into(),
        registration: ProviderRegistrationMode::InviteOnly,
        groups_claim: "groups".to_owned(),
        allowed_groups: Vec::new(),
        backchannel_logout: false,
        rp_initiated_logout: false,
        internal_url: None,
        forward_public_host: false,
    })
}

/// The first provider also issues the tokens of assistants.
pub fn test_oauth_options(public_base_url: &str, providers: Vec<ProviderOptions>) -> OAuthOptions {
    OAuthOptions {
        public_base_url: public_base_url.to_owned(),
        mcp_resource: format!("{public_base_url}/mcp"),
        external_as: ExternalAsOptions {
            provider_id: providers[0].id.clone(),
            required_scopes: vec!["context:read".to_owned()],
            default_scopes: EffectiveScopes::default(),
            introspect: false,
            introspection_url: None,
            introspection_client_id: None,
            introspection_client_secret: None,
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
        public_tool_list: false,
        providers: oauth
            .providers
            .iter()
            .map(|provider| SignInProvider {
                id: provider.id.clone(),
                display_name: provider.display_name.clone(),
                issuer: provider.issuer.clone(),
                registration: provider.registration,
            })
            .collect(),
        external_as: options::ExternalAsOptions {
            issuer: oauth.providers[0].issuer.clone(),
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
        accepts_files: true,
        plugin_defaults: PluginDefaults {
            max_initial_messages: 40,
            poll_interval: Duration::from_mins(7),
        },
    }
}

pub const TEST_DB_URL: &str = "postgres://myctx_mcp:pw@127.0.0.1/context";

pub fn test_state() -> anyhow::Result<ConsoleState> {
    let provider = ProviderOptions {
        internal_url: Some("http://127.0.0.1:8085".parse()?),
        registration: ProviderRegistrationMode::Group,
        allowed_groups: vec!["myctx".to_owned()],
        ..test_provider("rauthy", "https://id.ts.example.com/auth/v1")?
    };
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

pub fn test_plugins() -> Plugins {
    Plugins::new([
        Arc::new(MailPlugin::new(Arc::new(LiveImapTransport))) as _,
        Arc::new(PaperlessPlugin::new(Arc::new(LivePaperlessTransport))) as _,
    ])
}

/// Connections that only check settings. They need no database.
pub fn test_connections() -> anyhow::Result<Connections> {
    Ok(Connections::new(lazy_pools(TEST_DB_URL)?, test_plugins()))
}

pub fn test_state_with(oauth: OAuthOptions, db_url: &str) -> anyhow::Result<ConsoleState> {
    let pools = lazy_pools(db_url)?;
    Ok(ConsoleState {
        options: Arc::new(test_options(&oauth)),
        oauth: Arc::new(OAuthState::new(oauth, pools.clone())?),
        access: Access::new(pools.clone()),
        records: Records::new(pools.clone()),
        requests: Requests::new(pools.clone(), 3),
        search: Search::new(Arc::default(), pools.clone()),
        sign_ins: SignIns::new(pools.clone()),
        connections: Connections::new(pools.clone(), test_plugins()),
        plugins: None,
        blobs: Arc::new(TestBlobStore(|| async { None })),
        transfers: Arc::new(FileTransfers::new(
            Arc::new(myctx_transfers::test_support::test_options()),
            pools,
            None,
        )),
    })
}

pub fn test_sync_options() -> SyncOptions {
    SyncOptions {
        poll_tick: Duration::from_secs(11),
        max_message_bytes: 100_000,
        max_blob_bytes: 1_000_000,
        max_plugins_per_user: 2,
        allowed_private_hosts: Vec::new(),
    }
}

pub struct TestBlobStore<F>(pub F);

impl<F, Fut> BlobStore for TestBlobStore<F>
where
    F: Fn() -> Fut + Send + Sync,
    Fut: Future<Output = Option<myctx_types::BlobMeta>> + Send + 'static,
{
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
        _expected_sha256: Option<&str>,
    ) -> myctx_types::BoxFuture<'_, Result<myctx_blobs::BlobRangeStream, myctx_types::BlobError>>
    {
        Box::pin(async { Err(myctx_types::BlobError::Io(std::io::Error::other("noop"))) })
    }

    fn stat(
        &self,
        _blob_ref: &myctx_types::BlobRef,
    ) -> myctx_types::BoxFuture<'_, Result<Option<myctx_types::BlobMeta>, myctx_types::BlobError>>
    {
        let get = (self.0)();
        Box::pin(async move { Ok(get.await) })
    }

    fn delete(
        &self,
        _blob_ref: &myctx_types::BlobRef,
    ) -> myctx_types::BoxFuture<'_, Result<bool, myctx_types::BlobError>> {
        Box::pin(async { Ok(false) })
    }
}
