use std::collections::HashSet;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail};
use secrecy::ExposeSecret as _;
use uuid::Uuid;

use crate::config::{
    ClientAuthMethod, Config, LocalStoreConfig, ProviderRegistrationMode, RecipientPolicy,
    S3StoreConfig, StoreConfig,
};
use crate::db::DbPools;
use crate::files::{MAX_GEN_ENVELOPE_BYTES, ParsedIdentities, S3Client, decrypt_gen_kek_envelope};
use crate::oauth::probe_oidc_provider_discovery_and_jwks;
use crate::validated::StoreName;

/// Outcome of one diagnostic check in `lifecontext doctor`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorCheck {
    pub index: u8,
    pub name: &'static str,
    pub passed: bool,
    pub detail: String,
}

/// Complete 5-point diagnostic report returned by `lifecontext doctor`.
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
        for check in &self.checks {
            let badge = if check.passed { "[PASS]" } else { "[FAIL]" };
            let _ = writeln!(
                out,
                "{} [{}] {}: {}",
                badge, check.index, check.name, check.detail
            );
        }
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
        .any(|p| p.allows_jit_provisioning());
    if any_jit {
        "0 enabled users yet (users will auto-provision on first sign-in under registration=group/anyone)"
    } else {
        "0 enabled users in mcp.users_ro (run `lifecontext users add <username>` and `lifecontext users invite <username>` before first login)"
    }
}

/// Run the full 5-point `lifecontext doctor` suite from environment configuration.
/// Strictly read-only: never creates directories or mutates secrets on disk.
pub async fn run_doctor() -> DoctorReport {
    let config = match Config::load_from_env() {
        Ok(cfg) => cfg,
        Err(err) => {
            return DoctorReport {
                checks: vec![DoctorCheck {
                    index: 1,
                    name: "Config & secret files",
                    passed: false,
                    detail: format!("failed to load configuration: {err}"),
                }],
            };
        }
    };

    run_doctor_with_config(&config).await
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
        for provider in config.auth.providers() {
            let pid = provider.id.as_str();
            if provider.client_auth != ClientAuthMethod::None
                && config.secrets.oidc_client_secret(pid).is_none()
            {
                let env_name = provider
                    .client_secret_env
                    .as_deref()
                    .unwrap_or("LIFECONTEXT_OIDC_CLIENT_SECRET");
                bail!(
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
        }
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
                    .unwrap_or("LIFECONTEXT_INTROSPECTION_CLIENT_SECRET");
                bail!("auth.external_as.introspect = true requires {env_name} or {env_name}_FILE");
            }
            if let Some(ref path) = config.secrets.introspection_client_secret_path {
                let perm = check_key_file_permissions(path, "introspection client secret file")?;
                parts.push(format!("introspection secret ok ({perm})"));
            } else {
                parts.push("introspection secret ok (env var)".to_string());
            }
        }

        // 3. Sources AEAD encryption key
        if config.sources.enabled {
            let key = config.secrets.parse_sources_key()?;
            if key.is_none() {
                bail!(
                    "sources.enabled = true requires LIFECONTEXT_SOURCES_KEY_FILE or LIFECONTEXT_SOURCES_KEY"
                );
            }
            if let Some(ref path) = config.secrets.sources_key_path {
                let s_perm = check_key_file_permissions(path, "sources encryption key file")?;
                parts.push(format!("sources AEAD key ok ({s_perm})"));
            } else {
                parts.push("sources AEAD key ok (env var)".to_string());
            }
        } else if config.secrets.sources_key.is_some() || config.secrets.sources_key_path.is_some()
        {
            let _ = config.secrets.parse_sources_key()?;
            if let Some(ref path) = config.secrets.sources_key_path {
                let s_perm = check_key_file_permissions(path, "sources encryption key file")?;
                parts.push(format!(
                    "sources AEAD key ok ({s_perm}; sources.enabled = false)"
                ));
            } else {
                parts.push("sources AEAD key ok (env var; sources.enabled = false)".to_string());
            }
        }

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
            bail!(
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

/// `[2]` Connect PostgreSQL pools and run O(1) fail-closed `boot_self_check` (static roles + empty-GUC/empty-scope RLS + `mcp.*` tables).
async fn check_postgres_and_rls(config: &Config) -> DoctorCheck {
    let result = async {
        let pools = DbPools::connect(config).await?;
        let check_res = async {
            let users = pools.boot_self_check().await?;
            if config.sources.enabled {
                pools.verify_ingest_schema().await?;
            }
            Ok::<_, anyhow::Error>(users)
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
        let ingest_summary = if config.sources.enabled {
            "; ingest schema rw + isolation ok"
        } else {
            ""
        };
        Ok::<String, anyhow::Error>(format!(
            "connected as lifecontext_mcp; zero context/vault grants; static roles + fail-closed scoped RLS ok; mcp.* tables ok{ingest_summary}; {users_summary}"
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

/// `[3]` Verify every configured blob store in `config.files.stores`:
/// - `type = "local"`: `0700` permissions on `root`, `sha256/`, `.tmp/`, and writable probe in `.tmp`.
///   Skipped cleanly on remote-only S3 configs.
/// - `type = "s3"`: verifies secret file permissions, executes `ListObjectsV2` on `<prefix>/keys/`,
///   eagerly decrypts & verifies every generation in `store.generations` against its SHA-256
///   commitment (immediately zeroizing KEKs), warns on unlisted/retired `gen-<N>.age` or
///   `N >= min_next_gen`, and reports non-secret store telemetry.
pub async fn check_blob_stores(config: &Config) -> DoctorCheck {
    if config.files.stores.is_empty() {
        return DoctorCheck {
            index: 3,
            name: "Blob stores",
            passed: false,
            detail: "no blob stores configured in [files.stores]".to_string(),
        };
    }

    let mut details = Vec::with_capacity(config.files.stores.len());
    let mut failures = Vec::new();

    for (store_name, store_cfg) in &config.files.stores {
        let default_tag = if store_name == &config.files.default_store {
            " (default)"
        } else {
            ""
        };
        match store_cfg {
            StoreConfig::Local(local) => match check_local_store(local) {
                Ok(msg) => details.push(format!("[{store_name}{default_tag}] type=local {msg}")),
                Err(err) => {
                    failures.push(format!("[{store_name}{default_tag}] type=local {err:#}"));
                }
            },
            StoreConfig::S3(s3) => match check_s3_store(config, store_name, s3).await {
                Ok(msg) => details.push(format!("[{store_name}{default_tag}] type=s3 {msg}")),
                Err(err) => failures.push(format!("[{store_name}{default_tag}] type=s3 {err:#}")),
            },
        }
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

fn check_local_store(local: &LocalStoreConfig) -> Result<String> {
    let root = &local.blob_dir;
    let sha256_dir = root.join("sha256");
    let tmp_dir = root.join(".tmp");

    for dir in [root, &sha256_dir, &tmp_dir] {
        if !dir.is_dir() {
            bail!("directory {} does not exist", dir.display());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir)
                .with_context(|| format!("failed to stat {}", dir.display()))?
                .permissions()
                .mode()
                & 0o777;
            if mode != 0o700 {
                bail!(
                    "directory {} has mode {:04o}; expected 0700",
                    dir.display(),
                    mode
                );
            }
        }
    }

    let probe = tmp_dir.join(format!(".doctor-probe-{}", Uuid::now_v7()));
    fs::write(&probe, b"ok")
        .with_context(|| format!("failed writing probe file in {}", tmp_dir.display()))?;
    let data = fs::read(&probe)
        .with_context(|| format!("failed reading probe file in {}", tmp_dir.display()))?;
    fs::remove_file(&probe)
        .with_context(|| format!("failed removing probe file in {}", tmp_dir.display()))?;
    if data != b"ok" {
        bail!("probe file round-trip mismatch in {}", tmp_dir.display());
    }

    Ok(format!("{} (0700, .tmp writable)", root.display()))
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
    if let Some(ref p) = creds.access_key_id_path {
        let _ = check_key_file_permissions(p, "S3 access key file")?;
    }
    if let Some(ref p) = creds.secret_access_key_path {
        let _ = check_key_file_permissions(p, "S3 secret access key file")?;
    }
    if let Some(ref p) = creds.session_token_path {
        let _ = check_key_file_permissions(p, "S3 session token file")?;
    }
    if let Some(p) = config.secrets.store_identities_path(store_name) {
        let _ = check_key_file_permissions(p, "age identities file")?;
    }

    let identities_raw = config
        .secrets
        .store_identities(store_name)
        .with_context(|| format!("missing age identities for encrypted S3 store {store_name:?}"))?;
    let allow_legacy = store_cfg.encryption.recipient_policy == RecipientPolicy::LegacyReadOnly;
    let identities = ParsedIdentities::parse(identities_raw.expose_secret(), allow_legacy)
        .with_context(|| format!("failed parsing age identities for store {store_name:?}"))?;
    let loaded_identity_count = identities.len();

    let store_id = store_cfg.encryption.require_store_id()?;
    let active_gen = store_cfg.encryption.require_active_gen()?;
    let min_next_gen = store_cfg.encryption.require_min_next_gen()?;

    let client = S3Client::new(store_cfg, creds)
        .with_context(|| format!("failed initializing S3 client for store {store_name:?}"))?;

    // 1. List `<prefix>/keys/` to verify endpoint TLS, SigV4 auth, and bucket permissions,
    //    and scan for unlisted/retired or out-of-range generation envelopes.
    const MAX_KEYS_LIST_PAGES: usize = 100;
    let keys_prefix = format!("{}/", store_cfg.prefix.join_key("keys"));
    let mut listed_gen_ids: Vec<u32> = Vec::new();
    let mut cursor: Option<String> = None;
    let mut seen_tokens: HashSet<String> = HashSet::new();
    let mut pages = 0usize;
    loop {
        pages += 1;
        if pages > MAX_KEYS_LIST_PAGES {
            bail!(
                "S3 ListObjectsV2 on prefix {keys_prefix:?} exceeded {MAX_KEYS_LIST_PAGES} pages"
            );
        }
        let page = client
            .list_objects_v2(&keys_prefix, cursor.as_deref(), 100)
            .await
            .with_context(|| format!("S3 ListObjectsV2 failed on prefix {keys_prefix:?}"))?;
        for obj in page.objects {
            if let Some(rest) = obj.key.strip_prefix(&keys_prefix)
                && let Some(num_str) = rest
                    .strip_prefix("gen-")
                    .and_then(|s| s.strip_suffix(".age"))
                && let Ok(gen_id) = num_str.parse::<u32>()
                && rest == format!("gen-{gen_id}.age")
            {
                listed_gen_ids.push(gen_id);
            }
        }
        if page.is_truncated {
            let Some(next_tok) = page.next_continuation_token else {
                bail!(
                    "S3 ListObjectsV2 on prefix {keys_prefix:?} returned IsTruncated=true without NextContinuationToken"
                );
            };
            if !seen_tokens.insert(next_tok.clone()) {
                bail!(
                    "S3 ListObjectsV2 on prefix {keys_prefix:?} returned duplicate continuation token"
                );
            }
            cursor = Some(next_tok);
        } else {
            break;
        }
    }

    // 2. Eagerly fetch, decrypt, and verify EVERY configured generation against its SHA-256 commitment.
    let mut configured_gen_ids: HashSet<u32> =
        HashSet::with_capacity(store_cfg.encryption.generations.len());
    for g in &store_cfg.encryption.generations {
        configured_gen_ids.insert(g.id);
        let key = store_cfg.gen_key_object_key(g.id);
        let resp = client
            .get_object(&key, None, None)
            .await
            .with_context(|| format!("failed fetching generation key {key:?} from S3"))?;
        let ct = resp
            .into_bytes_bounded(MAX_GEN_ENVELOPE_BYTES)
            .await
            .with_context(|| format!("failed reading generation key {key:?} bytes"))?;
        let kek = decrypt_gen_kek_envelope(&ct, &identities, store_id, g.id, &g.commitment)
            .with_context(|| format!("generation {} verification failed for key {key:?}", g.id))?;
        drop(kek);
    }
    let verified_gens = configured_gen_ids.len();
    drop(identities);

    // 3. Warn if any unlisted/retired `gen-<N>.age` or `N >= min_next_gen` exists in S3.
    listed_gen_ids.sort_unstable();
    listed_gen_ids.dedup();
    let mut warnings = Vec::new();
    for gen_id in listed_gen_ids {
        if !configured_gen_ids.contains(&gen_id) {
            warnings.push(format!("unlisted/retired gen-{gen_id}.age present in S3"));
        }
        if gen_id >= min_next_gen {
            warnings.push(format!(
                "gen-{gen_id}.age in S3 has id >= min_next_gen ({min_next_gen})"
            ));
        }
    }

    let warning_suffix = if warnings.is_empty() {
        String::new()
    } else {
        format!("; WARNING: {}", warnings.join("; "))
    };

    Ok(format!(
        "store_id={store_id} active_gen={active_gen} min_next_gen={min_next_gen} verified_gens={verified_gens} identities={loaded_identity_count} recipients={}{warning_suffix}",
        store_cfg.encryption.recipients.len()
    ))
}

/// `[4]` Probe OIDC Discovery (`/.well-known/openid-configuration`) and JWKS (`EdDSA`/`ES256`/`RS256`)
/// across all configured OIDC providers.
pub async fn check_oidc_discovery_and_jwks(config: &Config) -> DoctorCheck {
    let providers = config.auth.providers();
    let mut details = Vec::with_capacity(providers.len());
    let mut failures = Vec::new();
    for provider in providers {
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
        Ok(format!(
            "provider={}, issuer={}, registration={reg_str}, required_scopes=[{}], introspect={}, allow_secrets={}, host={host} ({https_note}), origins={}",
            ext.provider_id,
            ext.issuer,
            ext.required_scopes.join(", "),
            ext.introspect,
            config.server.allow_secrets,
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
    use secrecy::SecretString;
    use tokio::net::TcpListener;

    use super::*;
    use crate::config::RuntimeSecrets;
    use crate::oauth::probe_oidc_discovery_and_jwks;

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
client_id = "lifecontext-console"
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
                "postgres://lifecontext_mcp:supersecret@127.0.0.1:5432/context".to_string(),
            ),
            oidc_client_secrets: Default::default(),
            oidc_client_secret_paths: Default::default(),
            introspection_client_secret: None,
            introspection_client_secret_path: None,
            sources_key: None,
            sources_key_path: None,
            store_secrets: Default::default(),
        };
        Config::from_toml_and_secrets(&toml, secrets)
    }

    #[tokio::test]
    async fn probe_oidc_discovery_and_jwks_verifies_headers_and_key_count() -> anyhow::Result<()> {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();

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

        let blob_dir = std::env::temp_dir().join(format!("lc-doc-jwks-{}", Uuid::now_v7()));
        let cfg = build_test_config(
            "https://ctx.example.com",
            &format!("http://{addr}"),
            &blob_dir,
            "",
        )?;
        let summary = probe_oidc_discovery_and_jwks(&cfg).await?;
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
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();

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

        let blob_dir = std::env::temp_dir().join(format!("lc-doc-empty-{}", Uuid::now_v7()));
        let cfg = build_test_config(
            "https://ctx.example.com",
            &format!("http://{addr}"),
            &blob_dir,
            "",
        )?;
        assert!(probe_oidc_discovery_and_jwks(&cfg).await.is_err());

        let check = check_oidc_discovery_and_jwks(&cfg).await;
        assert!(!check.passed);
        task.abort();
        Ok(())
    }

    #[test]
    fn zero_users_hint_is_registration_aware_and_never_mentions_bootstrap() -> anyhow::Result<()> {
        let dir = std::env::temp_dir().join(format!("lc-doc-reg-{}", Uuid::now_v7()));

        let group_cfg = build_test_config(
            "https://ctx.example.com",
            "http://127.0.0.1:8085",
            &dir,
            "registration = \"group\"\nallowed_groups = [\"lifecontext\"]",
        )?;
        let group_hint = format_zero_users_hint(&group_cfg);
        assert!(group_hint.contains("auto-provision"));
        assert!(!group_hint.contains("bootstrap"));

        let invite_cfg = build_test_config(
            "https://ctx.example.com",
            "http://127.0.0.1:8085",
            &dir,
            "registration = \"invite_only\"",
        )?;
        let invite_hint = format_zero_users_hint(&invite_cfg);
        assert!(invite_hint.contains("lifecontext users add"));
        assert!(!invite_hint.contains("bootstrap"));
        Ok(())
    }

    #[test]
    fn external_as_sanity_and_report_formatting_never_leak_secrets() -> anyhow::Result<()> {
        let dir = std::env::temp_dir().join(format!("lc-doc-sanity-{}", Uuid::now_v7()));
        let https_cfg = build_test_config(
            "https://ctx.example.com",
            "http://127.0.0.1:8085",
            &dir,
            "registration = \"group\"\nallowed_groups = [\"lifecontext\"]",
        )?;
        let c_https = check_external_as_sanity(&https_cfg);
        assert!(c_https.passed, "unexpected fail: {}", c_https.detail);
        assert!(c_https.detail.contains("HTTPS"));
        assert!(c_https.detail.contains("provider=rauthy"));
        assert!(c_https.detail.contains("registration=group"));
        assert!(c_https.detail.contains("required_scopes=[context:read]"));

        let http_cfg =
            build_test_config("http://127.0.0.1:8090", "http://127.0.0.1:8085", &dir, "")?;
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
    fn check_1_validates_sources_key_and_secret_file_permissions() -> anyhow::Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("lc-doc-sources-{}", Uuid::now_v7()));
        fs::create_dir_all(&dir)?;
        let src_key_file = dir.join("sources_key");
        let valid_hex = "0123456789abcdef".repeat(4);
        fs::write(&src_key_file, &valid_hex)?;

        let make_cfg = |enabled: bool,
                        sources_key: Option<String>,
                        sources_key_path: Option<std::path::PathBuf>| {
            let toml = format!(
                r#"
[server]
bind_addr = "127.0.0.1:8090"
public_base_url = "https://ctx.example.com"

[auth.provider]
id = "rauthy"
issuer = "https://id.ts.example.com/auth/v1"
client_id = "lifecontext-console"

[auth.external_as]
provider = "rauthy"
scopes_supported = ["context:read"]
required_scopes = ["context:read"]

[files]
blob_dir = "{}"

[sources]
enabled = {enabled}
"#,
                dir.display()
            );
            let secrets = RuntimeSecrets {
                db_url: SecretString::from(
                    "postgres://lifecontext_mcp:pw@127.0.0.1:5432/context".to_string(),
                ),
                oidc_client_secrets: Default::default(),
                oidc_client_secret_paths: Default::default(),
                introspection_client_secret: None,
                introspection_client_secret_path: None,
                sources_key: sources_key.map(SecretString::from),
                sources_key_path,
                store_secrets: Default::default(),
            };
            Config::from_toml_and_secrets(&toml, secrets)
        };

        // 1. sources.enabled = true without key -> FAIL
        let c_missing = check_config_and_secrets(&make_cfg(true, None, None)?);
        assert!(!c_missing.passed);
        assert!(c_missing.detail.contains("LIFECONTEXT_SOURCES_KEY"));

        // 2. sources.enabled = true with 0644 key file -> FAIL
        fs::set_permissions(&src_key_file, fs::Permissions::from_mode(0o644))?;
        let c_bad_perm = check_config_and_secrets(&make_cfg(
            true,
            Some(valid_hex.clone()),
            Some(src_key_file.clone()),
        )?);
        assert!(!c_bad_perm.passed);
        assert!(c_bad_perm.detail.contains("sources encryption key file"));

        // 3. sources.enabled = true with 0600 key file -> PASS
        fs::set_permissions(&src_key_file, fs::Permissions::from_mode(0o600))?;
        let c_ok = check_config_and_secrets(&make_cfg(
            true,
            Some(valid_hex.clone()),
            Some(src_key_file.clone()),
        )?);
        assert!(c_ok.passed, "expected pass, got: {}", c_ok.detail);
        assert!(c_ok.detail.contains("sources AEAD key ok"));

        // 4. sources.enabled = false with INVALID sources_key -> FAIL
        let c_disabled_bad =
            check_config_and_secrets(&make_cfg(false, Some("not-a-valid-key".to_string()), None)?);
        assert!(!c_disabled_bad.passed);

        // 5. sources.enabled = false with 0644 sources_key_path -> FAIL
        fs::set_permissions(&src_key_file, fs::Permissions::from_mode(0o644))?;
        let c_disabled_perm = check_config_and_secrets(&make_cfg(
            false,
            Some(valid_hex),
            Some(src_key_file.clone()),
        )?);
        assert!(!c_disabled_perm.passed);
        assert!(
            c_disabled_perm
                .detail
                .contains("sources encryption key file")
        );

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
