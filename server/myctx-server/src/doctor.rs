use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use myctx_age_keys::ParsedIdentities;
use myctx_blobs::{
    KeyEnvelopeBackend, LocalEncryptedDirs, LocalKeyEnvelopeBackend, LocalPlaintextBlobStore,
    S3Client, S3KeyEnvelopeBackend, decrypt_gen_kek_envelope, validate_local_store_dirfd_overlaps,
};
use myctx_config::stores;
use myctx_config::{
    ClientAuthMethod, Config, LocalEncryptedConfig, LocalPlaintextConfig, ProviderRegistrationMode,
    RecipientPolicy, S3StoreConfig, StoreConfig, StoreEncryptionConfig,
    verify_s3_credentials_file_modes,
};
use myctx_db::db::DbPools;
use myctx_identity::probe_oidc_provider_discovery_and_jwks;
use myctx_types::StoreName;
use secrecy::ExposeSecret as _;

use crate::options::oauth_options;
use crate::options::pool_options;
use crate::self_check::boot_self_check;

/// Outcome of one diagnostic check in `myctx doctor`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorCheck {
    pub index: u8,
    pub name: &'static str,
    pub passed: bool,
    pub detail: String,
}

/// Complete 5-point diagnostic report returned by `myctx doctor`.
#[derive(Debug, Clone)]
pub struct DoctorReport {
    pub checks: Vec<DoctorCheck>,
}

impl DoctorReport {
    pub fn all_passed(&self) -> bool {
        self.checks.iter().all(|c| c.passed)
    }

    pub fn failed_count(&self) -> usize {
        self.checks.iter().filter(|c| !c.passed).count()
    }

    pub fn format_report(&self) -> String {
        let mut out = String::new();
        self.checks.iter().for_each(|check| {
            let badge = if check.passed { "[PASS]" } else { "[FAIL]" };
            out.push_str(&format!(
                "{} [{}] {}: {}\n",
                badge, check.index, check.name, check.detail
            ));
        });
        out
    }
}

/// Registration-aware guidance printed when zero enabled users exist in `mcp.users_ro`.
/// Never recommends removed `bootstrap` commands, and never tells JIT-enabled deployments
/// (`registration = "group" | "anyone"`) that manual pre-registration is required.
pub fn format_zero_users_hint(config: &Config) -> &'static str {
    let any_jit = config
        .auth
        .providers()
        .iter()
        .any(|p| p.registration.allows_jit_provisioning());
    if any_jit {
        "0 enabled users yet (users will auto-provision on first sign-in under registration=group/anyone)"
    } else {
        "0 enabled users in mcp.users_ro (run `myctx users add <username>` and `myctx users invite <username>` before first login)"
    }
}

/// Run the full 5-point `myctx doctor` suite from environment configuration.
/// Strictly read-only: never creates directories or mutates secrets on disk.
pub async fn run_doctor() -> DoctorReport {
    let config = match Config::load_from_env() {
        Ok(cfg) => cfg,
        Err(err) => return config_not_loaded(&err),
    };

    run_doctor_with_config(&config).await
}

fn config_not_loaded(err: &anyhow::Error) -> DoctorReport {
    DoctorReport {
        checks: vec![DoctorCheck {
            index: 1,
            name: "Config & secret files",
            passed: false,
            detail: format!("failed to load configuration: {err:#}"),
        }],
    }
}

/// Run all 5 diagnostic checks against an already-loaded `Config`.
/// Executes checks `[2]`..`[5]` even if an earlier check fails so operators see every issue at once.
pub async fn run_doctor_with_config(config: &Config) -> DoctorReport {
    let mut checks = Vec::with_capacity(5);

    checks.push(check_config_and_secrets(config));
    checks.push(check_postgres_and_rls(config).await);
    checks.push(check_blob_stores(config).await);
    checks.push(check_oidc_discovery_and_jwks(config).await);
    checks.push(check_external_as_sanity(config));

    DoctorReport { checks }
}

/// `[1]` Validate required runtime secrets and strict `0600`/`0400` permissions on secret files.
pub fn check_config_and_secrets(config: &Config) -> DoctorCheck {
    let result = (|| -> Result<String> {
        let mut parts = Vec::new();

        // 1. Provider client secrets
        let mut oidc_secret_parts = Vec::new();
        config.auth.providers().iter().try_for_each(|provider| {
            let pid = provider.id.as_str();
            if provider.client_auth != ClientAuthMethod::None
                && config.secrets.oidc_client_secret(pid).is_none()
            {
                let env_name = provider
                    .client_secret_env
                    .as_deref()
                    .unwrap_or("MYCTX_OIDC_CLIENT_SECRET");
                anyhow::bail!(
                    "OIDC provider {pid:?} uses client_auth={:?} but {env_name} / {env_name}_FILE is not set",
                    provider.client_auth
                );
            }
            if let Some(path) = config.secrets.oidc_client_secret_path(pid) {
                let perm = check_key_file_permissions(path, "OIDC client secret file")?;
                oidc_secret_parts.push(format!("{pid}:{perm}"));
            } else if config.secrets.oidc_client_secret(pid).is_some() {
                oidc_secret_parts.push(format!("{pid}:env var"));
            }
            anyhow::Ok(())
        })?;
        if !oidc_secret_parts.is_empty() {
            parts.push(format!(
                "OIDC client secrets ok ({})",
                oidc_secret_parts.join(", ")
            ));
        }

        // 2. Optional RFC 7662 introspection secret
        if config.auth.external_as.introspect {
            if config.secrets.introspection_client_secret().is_none() {
                let env_name = config
                    .auth
                    .external_as
                    .introspection_client_secret_env
                    .as_deref()
                    .unwrap_or("MYCTX_INTROSPECTION_CLIENT_SECRET");
                anyhow::bail!(
                    "auth.external_as.introspect = true requires {env_name} or {env_name}_FILE"
                );
            }
            if let Some(ref path) = config.secrets.introspection_client_secret_path {
                let perm = check_key_file_permissions(path, "introspection client secret file")?;
                parts.push(format!("introspection secret ok ({perm})"));
            } else {
                parts.push("introspection secret ok (env var)".to_string());
            }
        }

        // 3. The key that opens the key of the database
        if let Some(key) = &config.secrets.server_key {
            ParsedIdentities::parse(key.expose_secret(), false)
                .context("invalid MYCTX_SERVER_KEY_FILE or MYCTX_SERVER_KEY")?;
            let source = match &config.secrets.server_key_path {
                Some(path) => check_key_file_permissions(path, "server key file")?,
                None => "env var".to_string(),
            };
            parts.push(format!("server key ok ({source})"));
        }

        // All other settings and secrets that stop the server when it starts.
        config.verify_runtime_prereqs()?;

        if parts.is_empty() {
            Ok("config valid (stateless RS mode; no local OAuth signing key required)".to_string())
        } else {
            Ok(format!("config valid; {}", parts.join("; ")))
        }
    })();

    match result {
        Ok(detail) => DoctorCheck {
            index: 1,
            name: "Config & secret files",
            passed: true,
            detail,
        },
        Err(err) => DoctorCheck {
            index: 1,
            name: "Config & secret files",
            passed: false,
            detail: err.to_string(),
        },
    }
}

/// Verify that a secret key file on disk is not group- or world-accessible (`0600` or `0400`).
pub fn check_key_file_permissions(path: &Path, label: &str) -> Result<String> {
    let meta =
        fs::metadata(path).with_context(|| format!("failed to stat {label} {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            anyhow::bail!(
                "{label} {} has mode {:04o}; expected 0600 or 0400 (no group/world permissions)",
                path.display(),
                mode
            );
        }
        Ok(format!("file mode {mode:04o}"))
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        Ok("file readable".to_string())
    }
}

/// `[2]` Connect PostgreSQL pools and run `boot_self_check`.
async fn check_postgres_and_rls(config: &Config) -> DoctorCheck {
    let result = async {
        let pools = DbPools::connect(&pool_options(config)?).await?;
        let check_res = async {
            myctx_schema::check_version(pools.system()).await?;
            boot_self_check(&pools).await
        }
        .await;
        pools.close().await;
        let users = check_res?;
        let usernames: Vec<&str> = users.iter().map(|u| u.username.as_str()).collect();
        let users_summary = if usernames.is_empty() {
            format_zero_users_hint(config).to_string()
        } else {
            format!(
                "{} enabled user(s) in mcp.users_ro: [{}]",
                usernames.len(),
                usernames.join(", ")
            )
        };
        Ok::<String, anyhow::Error>(format!(
            "connected as myctx_mcp; roles and rights ok, row-level security is on; {users_summary}"
        ))
    }
    .await;

    match result {
        Ok(detail) => DoctorCheck {
            index: 2,
            name: "PostgreSQL pools & fail-closed RLS",
            passed: true,
            detail,
        },
        Err(err) => DoctorCheck {
            index: 2,
            name: "PostgreSQL pools & fail-closed RLS",
            passed: false,
            detail: format!("{err:#}"),
        },
    }
}

/// `[3]` Strictly read-only verification of every configured blob store in `config.files.stores`
/// (RFC 0008 Section 6.3): NEVER creates, chmods, writes, or deletes any files.
/// - `LocalPlaintext`: verifies `root`, `sha256/`, `.tmp/` exist as non-symlink `0700` dirs and contain
///   no encrypted store artifacts (`.myctx-store`, `keys`, `blobs`).
/// - `LocalEncrypted`: verifies `root`, `keys/`, `blobs/`, `.tmp/` exist as non-symlink `0700`
///   dirs, no `sha256` artifact, valid `.myctx-store` (`store_id` match; warns on
///   `initial_store_name` mismatch), identity file
///   mode `0400`/`0600`, lists `keys/gen-*.age`, eagerly decrypts & commitment-verifies every
///   allowlisted generation (immediately zeroizing KEKs), and warns on unlisted/out-of-range
///   `gen-*.age`.
/// - `S3Encrypted`: verifies secret file permissions, executes `ListObjectsV2` on `<prefix>/keys/`,
///   eagerly decrypts & verifies every generation against its SHA-256 commitment, and warns on
///   unlisted/retired or out-of-range `gen-<N>.age`.
pub async fn check_blob_stores(config: &Config) -> DoctorCheck {
    if config.files.stores.is_empty() {
        return DoctorCheck {
            index: 3,
            name: "Blob stores",
            passed: false,
            detail: "no blob stores configured in [files.stores]".to_string(),
        };
    }

    let mut details = Vec::with_capacity(config.files.stores.len() + 1);
    let mut failures = Vec::new();
    let mut local_roots: Vec<(StoreName, PathBuf)> = Vec::new();

    for (store_name, store_cfg) in &config.files.stores {
        let default_tag = if store_name == &config.files.default_store {
            " (default)"
        } else {
            ""
        };
        match store_cfg {
            StoreConfig::LocalPlaintext(local) => match check_local_plaintext_store(local) {
                Ok(msg) => {
                    local_roots.push((store_name.clone(), local.blob_dir.clone()));
                    details.push(format!("[{store_name}{default_tag}] type=local {msg}"));
                }
                Err(err) => {
                    failures.push(format!("[{store_name}{default_tag}] type=local {err:#}"));
                }
            },
            StoreConfig::LocalEncrypted(enc) => {
                match check_local_encrypted_store(config, store_name, enc).await {
                    Ok(msg) => {
                        local_roots.push((store_name.clone(), enc.blob_dir.clone()));
                        details.push(format!(
                            "[{store_name}{default_tag}] type=local(encrypted) {msg}"
                        ));
                    }
                    Err(err) => {
                        failures.push(format!(
                            "[{store_name}{default_tag}] type=local(encrypted) {err:#}"
                        ));
                    }
                }
            }
            StoreConfig::S3Encrypted(s3) => match check_s3_store(config, store_name, s3).await {
                Ok(msg) => details.push(format!("[{store_name}{default_tag}] type=s3 {msg}")),
                Err(err) => failures.push(format!("[{store_name}{default_tag}] type=s3 {err:#}")),
            },
        }
    }

    #[cfg(unix)]
    if local_roots.len() > 1
        && let Err(err) = validate_local_store_dirfd_overlaps(&local_roots)
    {
        failures.push(format!("local store root overlap check failed: {err:#}"));
    }

    if failures.is_empty() {
        DoctorCheck {
            index: 3,
            name: "Blob stores",
            passed: true,
            detail: details.join(" | "),
        }
    } else {
        let mut combined = failures;
        combined.extend(details);
        DoctorCheck {
            index: 3,
            name: "Blob stores",
            passed: false,
            detail: combined.join(" | "),
        }
    }
}

fn check_local_plaintext_store(local: &LocalPlaintextConfig) -> Result<String> {
    let root = &local.blob_dir;
    LocalPlaintextBlobStore::check_dirs(root)?;
    Ok(format!(
        "{} (0700, sha256/ + .tmp/ ok, read-only)",
        root.display()
    ))
}

async fn verify_encrypted_store_keys(
    config: &Config,
    store_name: &StoreName,
    enc: &StoreEncryptionConfig,
    backend: &dyn KeyEnvelopeBackend,
    location_label: &str,
    warnings: &mut Vec<String>,
) -> Result<String> {
    if let Some(p) = config.secrets.store_identities_path(store_name) {
        let _ = check_key_file_permissions(p, "age identities file")?;
    }

    let identities_raw = config
        .secrets
        .store_identities(store_name)
        .with_context(|| format!("missing age identities for encrypted store {store_name:?}"))?;
    let allow_legacy = enc.recipient_policy == RecipientPolicy::LegacyReadOnly;
    let identities = ParsedIdentities::parse(identities_raw.expose_secret(), allow_legacy)
        .with_context(|| format!("failed parsing age identities for store {store_name:?}"))?;
    let loaded_identity_count = identities.len();

    let store_id = enc.require_store_id()?;
    let active_gen = enc.require_active_gen()?;
    let min_next_gen = enc.require_min_next_gen()?;

    let listed = backend.list_generations().await?;
    listed.non_canonical.iter().for_each(|name| {
        warnings.push(format!(
            "non-canonical key filename {name:?} in {location_label}"
        ));
    });

    // Eagerly read, decrypt, and commitment-verify EVERY allowlisted generation (zeroizing KEKs).
    let mut configured_gen_ids: HashSet<u32> = HashSet::with_capacity(enc.generations.len());
    for g in &enc.generations {
        configured_gen_ids.insert(g.id);
        let versioned = backend.read_envelope(g.id).await.with_context(|| {
            format!(
                "failed reading generation {} envelope at {}",
                g.id,
                backend.envelope_location(g.id)
            )
        })?;
        let kek =
            decrypt_gen_kek_envelope(&versioned.bytes, &identities, store_id, g.id, &g.commitment)
                .with_context(|| {
                    format!(
                        "generation {} verification failed for {}",
                        g.id,
                        backend.envelope_location(g.id)
                    )
                })?;
        drop(kek);
    }
    let verified_gens = configured_gen_ids.len();
    drop(identities);

    listed.canonical.into_iter().for_each(|gen_id| {
        if !configured_gen_ids.contains(&gen_id) {
            warnings.push(format!(
                "unlisted/retired gen-{gen_id}.age present in {location_label}"
            ));
        }
        if gen_id >= min_next_gen {
            warnings.push(format!(
                "gen-{gen_id}.age in {location_label} has id >= min_next_gen ({min_next_gen})"
            ));
        }
    });

    let warning_suffix = if warnings.is_empty() {
        String::new()
    } else {
        format!("; WARNING: {}", warnings.join("; "))
    };

    Ok(format!(
        "store_id={store_id} active_gen={active_gen} min_next_gen={min_next_gen} verified_gens={verified_gens} identities={loaded_identity_count} recipients={}{warning_suffix}",
        enc.recipients.len()
    ))
}

async fn check_local_encrypted_store(
    config: &Config,
    store_name: &StoreName,
    store_cfg: &LocalEncryptedConfig,
) -> Result<String> {
    let root = &store_cfg.blob_dir;
    let dirs =
        LocalEncryptedDirs::open(store_name, root, store_cfg.encryption.require_store_id()?)?;
    let mut warnings = Vec::new();
    let marker = &dirs.marker;
    if &marker.initial_store_name != store_name {
        warnings.push(format!(
            "marker initial_store_name {:?} differs from configured store name {:?} \
             (destructive gc-blobs will fail closed until names align)",
            marker.initial_store_name, store_name
        ));
    }

    let backend = LocalKeyEnvelopeBackend::new(dirs.keys);
    let summary = verify_encrypted_store_keys(
        config,
        store_name,
        &store_cfg.encryption,
        &backend,
        "keys/",
        &mut warnings,
    )
    .await?;
    Ok(format!("{} {summary}", root.display()))
}

async fn check_s3_store(
    config: &Config,
    store_name: &StoreName,
    store_cfg: &S3StoreConfig,
) -> Result<String> {
    let creds = config
        .secrets
        .s3_credentials(store_name)
        .with_context(|| format!("missing S3 credentials for store {store_name:?}"))?;
    verify_s3_credentials_file_modes(store_name, creds)?;

    let connection = stores::s3_connection(store_cfg);
    let client = S3Client::new(&connection, &stores::s3_credentials(creds))
        .with_context(|| format!("failed initializing S3 client for store {store_name:?}"))?;
    let backend = S3KeyEnvelopeBackend::new(client, connection);
    let mut warnings = Vec::new();
    verify_encrypted_store_keys(
        config,
        store_name,
        &store_cfg.encryption,
        &backend,
        "S3",
        &mut warnings,
    )
    .await
}

/// `[4]` Probe OIDC Discovery (`/.well-known/openid-configuration`) and JWKS (`EdDSA`/`ES256`/`RS256`)
/// across all configured OIDC providers.
pub async fn check_oidc_discovery_and_jwks(config: &Config) -> DoctorCheck {
    let providers = oauth_options(config).providers;
    let mut details = Vec::with_capacity(providers.len());
    let mut failures = Vec::new();
    for provider in &providers {
        match probe_oidc_provider_discovery_and_jwks(provider).await {
            Ok(summary) => {
                let prefix = if providers.len() > 1 {
                    format!("[{}] ", provider.id)
                } else {
                    String::new()
                };
                details.push(format!(
                    "{prefix}issuer={}; fetched {} JWK(s), {} supported signature key(s) [{}]",
                    summary.issuer,
                    summary.total_keys,
                    summary.supported_sig_keys,
                    summary.algorithms.join(", ")
                ));
            }
            Err(err) => {
                failures.push(format!("[{}] {err:#}", provider.id));
            }
        }
    }
    if failures.is_empty() {
        DoctorCheck {
            index: 4,
            name: "OIDC Discovery & JWKS reachability",
            passed: true,
            detail: details.join(" | "),
        }
    } else {
        DoctorCheck {
            index: 4,
            name: "OIDC Discovery & JWKS reachability",
            passed: false,
            detail: failures.join(" | "),
        }
    }
}

/// `[5]` Verify external-AS RFC 9728 resource server config, public URL, host/origins, and policy flags.
pub fn check_external_as_sanity(config: &Config) -> DoctorCheck {
    let result = (|| -> Result<String> {
        let base = config.server.public_base_url_trimmed();
        let host = config.server.public_host()?;
        let rmcp_origins = config.server.rmcp_allowed_origins()?;
        let https_note = if base.starts_with("https://") {
            "HTTPS"
        } else {
            "WARNING: non-HTTPS public_base_url (expected https:// in production)"
        };
        let ext = &config.auth.external_as;
        let provider = config.auth.external_as_provider();
        let reg_str = match provider.registration {
            ProviderRegistrationMode::InviteOnly => "invite_only",
            ProviderRegistrationMode::Group => "group",
            ProviderRegistrationMode::Anyone => "anyone",
        };
        let default_scopes_note = if ext.default_scopes.is_empty() {
            String::new()
        } else {
            format!(
                ", default_scopes=[{}]",
                ext.default_scopes.to_strings().join(", ")
            )
        };
        Ok(format!(
            "provider={}, issuer={}, registration={reg_str}, required_scopes=[{}]{default_scopes_note}, introspect={}, public_tool_list={}, host={host} ({https_note}), origins={}",
            ext.provider_id,
            ext.issuer,
            ext.required_scopes.join(", "),
            ext.introspect,
            config.server.public_tool_list,
            rmcp_origins.len(),
        ))
    })();

    match result {
        Ok(detail) => DoctorCheck {
            index: 5,
            name: "External AS & resource server sanity",
            passed: true,
            detail,
        },
        Err(err) => DoctorCheck {
            index: 5,
            name: "External AS & resource server sanity",
            passed: false,
            detail: err.to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use axum::http::{HeaderMap, header};
    use axum::routing::get;
    use axum::{Json, Router};
    use jsonwebtoken::jwk::{Jwk, PublicKeyUse};
    use jsonwebtoken::{Algorithm, EncodingKey};
    use myctx_config::RuntimeSecrets;
    use rstest::rstest;
    use secrecy::SecretString;
    use tokio::net::TcpListener;

    use super::*;

    const ED25519_PKCS8_PREFIX: [u8; 16] = [
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];

    fn ed25519_test_jwk(seed_byte: u8, kid: &str, key_use: PublicKeyUse) -> anyhow::Result<Jwk> {
        let mut der = [0u8; 48];
        der[..16].copy_from_slice(&ED25519_PKCS8_PREFIX);
        der[16..].fill(seed_byte);
        let enc = EncodingKey::from_ed_der(&der);
        let mut jwk = Jwk::from_encoding_key(&enc, Algorithm::EdDSA)?;
        jwk.common.key_id = Some(kid.to_string());
        jwk.common.public_key_use = Some(key_use);
        Ok(jwk)
    }

    fn build_test_config(
        public_base_url: &str,
        rauthy_internal_url: &str,
        blob_dir: &Path,
        registration_block: &str,
    ) -> anyhow::Result<Config> {
        let toml = format!(
            r#"
[server]
bind_addr = "127.0.0.1:8090"
public_base_url = "{public_base_url}"

[server.origins]
base = "bundled"

[auth.provider]
id = "rauthy"
issuer = "https://id.ts.example.com/auth/v1"
internal_url = "{rauthy_internal_url}"
forward_public_host = true
client_id = "myctx-console"
{registration_block}

[auth.external_as]
provider = "rauthy"
scopes_supported = ["context:read", "context:write", "vault:read"]
required_scopes = ["context:read"]

[files]
blob_dir = "{}"
"#,
            blob_dir.display()
        );

        let secrets = RuntimeSecrets {
            db_url: SecretString::from(
                "postgres://myctx_mcp:supersecret@127.0.0.1:5432/context".to_string(),
            ),
            oidc_client_secrets: Default::default(),
            oidc_client_secret_paths: Default::default(),
            introspection_client_secret: None,
            introspection_client_secret_path: None,
            server_key: None,
            server_key_path: None,
            embedding_profiles: Default::default(),
            store_secrets: Default::default(),
        };
        Config::from_toml_and_secrets(&toml, secrets)
    }

    #[tokio::test]
    async fn probe_oidc_discovery_and_jwks_verifies_headers_and_key_count() -> anyhow::Result<()> {
        let jwk1 = ed25519_test_jwk(1, "k1", PublicKeyUse::Signature)?;
        let jwk2 = ed25519_test_jwk(2, "k2", PublicKeyUse::Signature)?;
        let jwk_enc = ed25519_test_jwk(3, "k-enc", PublicKeyUse::Encryption)?;
        let jwks_val = serde_json::json!({ "keys": [jwk1, jwk2, jwk_enc] });

        let app = Router::new()
            .route(
                "/auth/v1/.well-known/openid-configuration",
                get(|headers: HeaderMap| async move {
                    assert_eq!(
                        headers.get(header::HOST).and_then(|v| v.to_str().ok()),
                        Some("id.ts.example.com")
                    );
                    assert_eq!(
                        headers
                            .get("X-Forwarded-Proto")
                            .and_then(|v| v.to_str().ok()),
                        Some("https")
                    );
                    Json(serde_json::json!({
                        "issuer": "https://id.ts.example.com/auth/v1",
                        "authorization_endpoint": "https://id.ts.example.com/auth/v1/oidc/authorize",
                        "token_endpoint": "https://id.ts.example.com/auth/v1/oidc/token",
                        "jwks_uri": "https://id.ts.example.com/auth/v1/oidc/certs"
                    }))
                }),
            )
            .route(
                "/auth/v1/oidc/certs",
                get(move |headers: HeaderMap| {
                    let jwks_val = jwks_val.clone();
                    async move {
                        assert_eq!(
                            headers.get(header::HOST).and_then(|v| v.to_str().ok()),
                            Some("id.ts.example.com")
                        );
                        assert_eq!(
                            headers
                                .get("X-Forwarded-Proto")
                                .and_then(|v| v.to_str().ok()),
                            Some("https")
                        );
                        assert_eq!(
                            headers.get("X-Forwarded-For").and_then(|v| v.to_str().ok()),
                            Some("127.0.0.1")
                        );
                        Json(jwks_val)
                    }
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let task = tokio::spawn(async move { axum::serve(listener, app).await });

        let blob_dir = myctx_test_basics::TestTempDir::uncreated("doc-jwks");
        let cfg = build_test_config(
            "https://ctx.example.com",
            &format!("http://{addr}"),
            blob_dir.path(),
            "",
        )?;
        let summary =
            probe_oidc_provider_discovery_and_jwks(&oauth_options(&cfg).providers[0]).await?;
        assert_eq!(summary.total_keys, 3);
        assert_eq!(summary.supported_sig_keys, 2);
        assert_eq!(summary.algorithms, vec!["EdDSA"]);

        let check = check_oidc_discovery_and_jwks(&cfg).await;
        assert!(check.passed, "expected pass, got: {}", check.detail);
        assert_eq!(check.name, "OIDC Discovery & JWKS reachability");
        assert!(
            check
                .detail
                .contains("2 supported signature key(s) [EdDSA]")
        );

        task.abort();
        Ok(())
    }

    #[tokio::test]
    async fn probe_oidc_discovery_and_jwks_rejects_empty_or_enc_only_keyset() -> anyhow::Result<()>
    {
        let jwk_enc = ed25519_test_jwk(9, "enc-only", PublicKeyUse::Encryption)?;
        let jwks_val = serde_json::json!({ "keys": [jwk_enc] });
        let app = Router::new()
            .route(
                "/auth/v1/.well-known/openid-configuration",
                get(|| async {
                    Json(serde_json::json!({
                        "issuer": "https://id.ts.example.com/auth/v1",
                        "authorization_endpoint": "https://id.ts.example.com/auth/v1/oidc/authorize",
                        "token_endpoint": "https://id.ts.example.com/auth/v1/oidc/token",
                        "jwks_uri": "https://id.ts.example.com/auth/v1/oidc/certs"
                    }))
                }),
            )
            .route(
                "/auth/v1/oidc/certs",
                get(move || {
                    let jwks_val = jwks_val.clone();
                    async move { Json(jwks_val) }
                }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let task = tokio::spawn(async move { axum::serve(listener, app).await });

        let blob_dir = myctx_test_basics::TestTempDir::uncreated("doc-empty");
        let cfg = build_test_config(
            "https://ctx.example.com",
            &format!("http://{addr}"),
            blob_dir.path(),
            "",
        )?;
        assert!(
            probe_oidc_provider_discovery_and_jwks(&oauth_options(&cfg).providers[0])
                .await
                .is_err()
        );

        let check = check_oidc_discovery_and_jwks(&cfg).await;
        assert!(!check.passed);
        task.abort();
        Ok(())
    }

    #[test]
    fn zero_users_hint_is_registration_aware_and_never_mentions_bootstrap() -> anyhow::Result<()> {
        let dir = myctx_test_basics::TestTempDir::uncreated("doc-reg");

        let group_cfg = build_test_config(
            "https://ctx.example.com",
            "http://127.0.0.1:8085",
            dir.path(),
            "registration = \"group\"\nallowed_groups = [\"myctx\"]",
        )?;
        let group_hint = format_zero_users_hint(&group_cfg);
        assert!(group_hint.contains("auto-provision"));
        assert!(!group_hint.contains("bootstrap"));

        let invite_cfg = build_test_config(
            "https://ctx.example.com",
            "http://127.0.0.1:8085",
            dir.path(),
            "registration = \"invite_only\"",
        )?;
        let invite_hint = format_zero_users_hint(&invite_cfg);
        assert!(invite_hint.contains("myctx users add"));
        assert!(!invite_hint.contains("bootstrap"));
        Ok(())
    }

    #[test]
    fn the_report_names_the_wrong_entry_of_the_settings() -> anyhow::Result<()> {
        let dir = myctx_test_basics::TestTempDir::uncreated("doc-wrong-entry");
        let Err(err) = build_test_config(
            "https://ctx.example.com",
            "http://127.0.0.1:8085",
            dir.path(),
            "[plugins]\nallowed_private_hosts = [\"mail.example:993\"]",
        ) else {
            anyhow::bail!("the entry is no host");
        };
        let report = config_not_loaded(&err).format_report();
        assert!(
            report.contains("\"mail.example:993\" is not a host"),
            "{report}"
        );
        Ok(())
    }

    #[rstest]
    #[case::unknown_setting("client_secret = \"made-up-secret\"", "client_secret")]
    #[case::not_the_name_of_a_variable(
        "client_auth = \"client_secret_basic\"\nclient_secret_env = \"made-up-secret\"",
        "client_secret_env"
    )]
    #[case::password_in_an_origin(
        "[server.origins]\nadditional = [\"https://ok.example.com\", \"https://alice:made-up-secret@id.example.com/path\"]",
        "server.origins.additional, entry 2"
    )]
    #[case::password_in_a_url(
        "internal_url = \"https://alice:made-up-secret@id.example.com\"",
        "internal_url"
    )]
    fn the_report_hides_a_secret_in_the_wrong_place(
        #[case] settings: &str,
        #[case] named: &str,
    ) -> anyhow::Result<()> {
        let secrets = build_test_config(
            "https://ctx.example.com",
            "http://127.0.0.1:8085",
            Path::new("/var/lib/myctx/blobs"),
            "",
        )?
        .secrets;
        let toml = format!(
            "[server]\npublic_base_url = \"https://ctx.example.com\"\n[auth.provider]\nissuer = \"https://id.example.com\"\nclient_id = \"myctx-console\"\n{settings}"
        );
        let Err(err) = Config::from_toml_and_secrets(&toml, secrets) else {
            anyhow::bail!("these settings are wrong");
        };
        let report = config_not_loaded(&err).format_report();
        assert!(report.contains(named), "{report}");
        assert!(!report.contains("made-up-secret"), "{report}");
        Ok(())
    }

    #[test]
    fn external_as_sanity_and_report_formatting_never_leak_secrets() -> anyhow::Result<()> {
        let dir = myctx_test_basics::TestTempDir::uncreated("doc-sanity");
        let https_cfg = build_test_config(
            "https://ctx.example.com",
            "http://127.0.0.1:8085",
            dir.path(),
            "registration = \"group\"\nallowed_groups = [\"myctx\"]",
        )?;
        let c_https = check_external_as_sanity(&https_cfg);
        assert!(c_https.passed, "unexpected fail: {}", c_https.detail);
        assert!(c_https.detail.contains("HTTPS"));
        assert!(c_https.detail.contains("provider=rauthy"));
        assert!(c_https.detail.contains("registration=group"));
        assert!(c_https.detail.contains("required_scopes=[context:read]"));
        assert!(!c_https.detail.contains("default_scopes="));

        let toml_with_defaults = r#"
[server]
bind_addr = "127.0.0.1:8090"
public_base_url = "https://ctx.example.com"

[auth.provider]
id = "rauthy"
issuer = "https://id.ts.example.com/auth/v1"
client_id = "myctx-console"

[auth.external_as]
provider = "rauthy"
scopes_supported = ["openid", "email", "groups"]
required_scopes = ["openid", "email", "groups"]
default_scopes = ["context:read", "context:write"]
"#;
        let cfg_with_defaults = Config::from_toml_and_secrets(
            toml_with_defaults,
            RuntimeSecrets::empty_for_db_url("postgres://myctx_mcp:pw@127.0.0.1:5432/context"),
        )?;
        let c_defaults = check_external_as_sanity(&cfg_with_defaults);
        assert!(c_defaults.passed);
        assert!(
            c_defaults
                .detail
                .contains("default_scopes=[context:read, context:write]")
        );

        let http_cfg = build_test_config(
            "http://127.0.0.1:8090",
            "http://127.0.0.1:8085",
            dir.path(),
            "",
        )?;
        let c_http = check_external_as_sanity(&http_cfg);
        assert!(c_http.passed);
        assert!(c_http.detail.contains("WARNING: non-HTTPS"));

        let report = DoctorReport {
            checks: vec![check_config_and_secrets(&https_cfg), c_https],
        };
        let rendered = report.format_report();
        assert!(rendered.contains("[PASS] [1]"));
        assert!(rendered.contains("[PASS] [5]"));
        assert!(!rendered.contains("supersecret"));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn check_1_validates_the_server_key_and_its_file() -> anyhow::Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let dir = myctx_test_basics::TestTempDir::new("doc-server-key")?;
        let key_file = dir.join("server_key");
        let (private, _public) = myctx_sealing::new_identity()?;
        let private = private.expose_secret().to_owned();
        fs::write(&key_file, &private)?;

        let make_cfg = |enabled: bool,
                        server_key: Option<String>,
                        server_key_path: Option<std::path::PathBuf>| {
            let toml = format!(
                r#"
[server]
bind_addr = "127.0.0.1:8090"
public_base_url = "https://ctx.example.com"

[auth.provider]
id = "rauthy"
issuer = "https://id.ts.example.com/auth/v1"
client_id = "myctx-console"

[auth.external_as]
provider = "rauthy"
scopes_supported = ["context:read"]
required_scopes = ["context:read"]

[files]
blob_dir = "{}"

[plugins]
enabled = {enabled}
"#,
                dir.path().display()
            );
            let secrets = RuntimeSecrets {
                db_url: SecretString::from(
                    "postgres://myctx_mcp:pw@127.0.0.1:5432/context".to_string(),
                ),
                oidc_client_secrets: Default::default(),
                oidc_client_secret_paths: Default::default(),
                introspection_client_secret: None,
                introspection_client_secret_path: None,
                server_key: server_key.map(SecretString::from),
                server_key_path,
                embedding_profiles: Default::default(),
                store_secrets: Default::default(),
            };
            Config::from_toml_and_secrets(&toml, secrets)
        };

        // 1. plugins.enabled = true without key -> FAIL
        let c_missing = check_config_and_secrets(&make_cfg(true, None, None)?);
        assert!(!c_missing.passed);
        assert!(c_missing.detail.contains("MYCTX_SERVER_KEY"));

        // 2. plugins.enabled = true with 0644 key file -> FAIL
        fs::set_permissions(&key_file, fs::Permissions::from_mode(0o644))?;
        let c_bad_perm = check_config_and_secrets(&make_cfg(
            true,
            Some(private.clone()),
            Some(key_file.clone()),
        )?);
        assert!(!c_bad_perm.passed);
        assert!(c_bad_perm.detail.contains("server key file"));

        // 3. plugins.enabled = true with 0600 key file -> PASS
        fs::set_permissions(&key_file, fs::Permissions::from_mode(0o600))?;
        let c_ok = check_config_and_secrets(&make_cfg(
            true,
            Some(private.clone()),
            Some(key_file.clone()),
        )?);
        assert!(c_ok.passed, "expected pass, got: {}", c_ok.detail);
        assert!(c_ok.detail.contains("server key ok"));

        // 4. plugins.enabled = false with an invalid server key -> FAIL
        let c_disabled_bad =
            check_config_and_secrets(&make_cfg(false, Some("not-a-valid-key".to_string()), None)?);
        assert!(!c_disabled_bad.passed);

        // 5. plugins.enabled = false with 0644 key file -> FAIL
        fs::set_permissions(&key_file, fs::Permissions::from_mode(0o644))?;
        let c_disabled_perm =
            check_config_and_secrets(&make_cfg(false, Some(private), Some(key_file))?);
        assert!(!c_disabled_perm.passed);
        assert!(c_disabled_perm.detail.contains("server key file"));

        // 6. What only the start of the server checks -> FAIL
        let mut no_provider = make_cfg(false, None, None)?;
        no_provider.embeddings.mode = myctx_config::EmbeddingMode::Hybrid;
        let c_no_provider = check_config_and_secrets(&no_provider);
        assert!(!c_no_provider.passed);
        assert!(
            c_no_provider
                .detail
                .contains("embeddings require a provider")
        );

        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn doctor_blob_stores_is_strictly_read_only_and_warns_on_keys() -> anyhow::Result<()> {
        use std::collections::HashMap;
        use std::os::unix::fs::PermissionsExt as _;

        use age::secrecy::ExposeSecret as _;
        use myctx_age_keys::AgeRecipient;
        use myctx_blobs::{GenKekEnvelope, encrypt_gen_kek_envelope, init_local_encrypted_store};
        use myctx_config::StoreSecrets;
        use myctx_types::StoreId;

        let base = myctx_test_basics::TestTempDir::new("doc-ro")?;
        let cas_dir = base.join("cas");
        let enc_dir = base.join("enc");
        fs::create_dir_all(cas_dir.join("sha256"))?;
        fs::create_dir_all(cas_dir.join(".tmp"))?;
        [&cas_dir, &cas_dir.join("sha256"), &cas_dir.join(".tmp")]
            .into_iter()
            .try_for_each(|d| {
                fs::set_permissions(d, fs::Permissions::from_mode(0o700))?;
                anyhow::Ok(())
            })?;

        // Initialize `LocalEncrypted` store under initial name `orig_enc`
        let id = age::pq::Identity::generate();
        let rec = AgeRecipient::try_new(id.to_public().to_string())?;
        let store_id = StoreId::now_v7();
        let init_name = StoreName::parse_strict("orig_enc")?;
        let (env, _kek, commitment) = GenKekEnvelope::generate(store_id, 1)?;
        let env_ct = encrypt_gen_kek_envelope(
            &env,
            std::slice::from_ref(&rec),
            myctx_blobs::RecipientPolicy::PqRequired,
        )?;
        let _marker =
            init_local_encrypted_store(&enc_dir, &init_name, store_id, &env_ct, &[]).await?;

        // Write owner-only identity file (0400)
        let id_file = base.join("id.key");
        fs::write(&id_file, id.to_string().expose_secret())?;
        fs::set_permissions(&id_file, fs::Permissions::from_mode(0o400))?;

        let build_multi_cfg = |enc_store_name: &str, id_path: Option<PathBuf>| {
            let toml = format!(
                r#"
[server]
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
default_store = "{enc_store_name}"

[files.stores.local]
type = "local"
blob_dir = "{cas}"

[files.stores.{enc_store_name}]
type = "local"
blob_dir = "{enc}"

[files.stores.{enc_store_name}.encryption]
mode = "encrypted"
store_id = "{sid}"
recipient_policy = "pq-required"
active_gen = 1
min_next_gen = 2
generations = [{{ id = 1, commitment = "{commit}" }}]
recipients = ["{pub_rec}"]
"#,
                cas = cas_dir.display(),
                enc = enc_dir.display(),
                sid = store_id,
                commit = commitment,
                pub_rec = rec.as_str(),
            );
            let mut store_secrets = HashMap::new();
            let sname = StoreName::parse_strict(enc_store_name)?;
            store_secrets.insert(
                sname,
                StoreSecrets {
                    s3: None,
                    identities: Some(SecretString::from(
                        id.to_string().expose_secret().to_string(),
                    )),
                    identities_path: id_path,
                },
            );
            let mut secrets =
                RuntimeSecrets::empty_for_db_url("postgres://myctx_mcp:pw@127.0.0.1:5432/context");
            secrets.store_secrets = store_secrets;
            Config::from_toml_and_secrets(&toml, secrets)
        };

        // 1. Clean check passes with ZERO writes in `.tmp/`
        let cfg_clean = build_multi_cfg("orig_enc", Some(id_file.clone()))?;
        let c_clean = check_blob_stores(&cfg_clean).await;
        assert!(c_clean.passed, "expected pass, got: {}", c_clean.detail);
        assert!(c_clean.detail.contains("type=local"));
        assert!(c_clean.detail.contains("type=local(encrypted)"));
        assert_eq!(fs::read_dir(cas_dir.join(".tmp"))?.count(), 0);
        assert_eq!(fs::read_dir(enc_dir.join(".tmp"))?.count(), 0);

        // 2. Renamed store + unlisted/out-of-range `gen-5.age` emits BOTH warnings
        let unlisted_key = enc_dir.join("keys").join("gen-5.age");
        fs::write(&unlisted_key, b"unlisted")?;
        fs::set_permissions(&unlisted_key, fs::Permissions::from_mode(0o600))?;
        let cfg_renamed = build_multi_cfg("renamed_enc", Some(id_file.clone()))?;
        let c_renamed = check_blob_stores(&cfg_renamed).await;
        assert!(
            c_renamed.passed,
            "expected pass with warnings: {}",
            c_renamed.detail
        );
        assert!(
            c_renamed.detail.contains("initial_store_name"),
            "missing initial_store_name warning: {}",
            c_renamed.detail
        );
        assert!(
            c_renamed.detail.contains("unlisted/retired gen-5.age"),
            "missing unlisted gen warning: {}",
            c_renamed.detail
        );
        assert!(
            c_renamed.detail.contains("id >= min_next_gen"),
            "missing min_next_gen warning: {}",
            c_renamed.detail
        );
        fs::remove_file(&unlisted_key)?;

        // 4. Strictly read-only on read-only (0500) directory: fails mode check WITHOUT chmod or writing files!
        fs::set_permissions(cas_dir.join(".tmp"), fs::Permissions::from_mode(0o500))?;
        let c_ro = check_blob_stores(&cfg_clean).await;
        assert!(!c_ro.passed, "0500 .tmp dir must fail 0700 mode check");
        let after_mode = fs::metadata(cas_dir.join(".tmp"))?.permissions().mode() & 0o777;
        assert_eq!(after_mode, 0o500, "doctor must NEVER chmod directories");
        assert_eq!(fs::read_dir(cas_dir.join(".tmp"))?.count(), 0);
        fs::set_permissions(cas_dir.join(".tmp"), fs::Permissions::from_mode(0o700))?;

        // 5. Plaintext downgrade artifact (`.myctx-store` inside `LocalPlaintext`) fails closed
        fs::write(cas_dir.join(".myctx-store"), b"{}")?;
        let c_downgrade = check_blob_stores(&cfg_clean).await;
        assert!(
            !c_downgrade.passed,
            "encrypted marker inside LocalPlaintext must fail closed"
        );
        fs::remove_file(cas_dir.join(".myctx-store"))?;

        // 6. Permissive identity file mode (0644) fails closed
        fs::set_permissions(&id_file, fs::Permissions::from_mode(0o644))?;
        let c_id_perm = check_blob_stores(&cfg_clean).await;
        assert!(!c_id_perm.passed, "0644 identity file must fail doctor");

        Ok(())
    }
}
