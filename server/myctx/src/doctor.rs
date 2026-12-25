use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use myctx_blobs::{
    KeyEnvelopeBackend, LocalKeyEnvelopeBackend, MAINTENANCE_LOCK_FILE, ParsedIdentities, S3Client,
    S3KeyEnvelopeBackend, SafeDir, check_local_encrypted_no_cas_artifacts,
    check_local_plaintext_no_encrypted_artifacts, decrypt_gen_kek_envelope,
    read_and_validate_marker, validate_local_store_dirfd_overlaps,
};
use secrecy::ExposeSecret as _;

use crate::config::{
    ClientAuthMethod, Config, LocalEncryptedConfig, LocalPlaintextConfig, ProviderRegistrationMode,
    RecipientPolicy, S3StoreConfig, StoreConfig, StoreEncryptionConfig,
    verify_s3_credentials_file_modes,
};
use crate::db::DbPools;
use crate::oauth::probe_oidc_provider_discovery_and_jwks;
use crate::self_check::{boot_self_check, verify_ingest_schema};
use crate::validated::StoreName;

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
        .any(|p| p.allows_jit_provisioning());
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

        // 3. Sources AEAD encryption key
        if config.sources.enabled {
            let key = config.secrets.parse_sources_key()?;
            if key.is_none() {
                anyhow::bail!(
                    "sources.enabled = true requires MYCTX_SOURCES_KEY_FILE or MYCTX_SOURCES_KEY"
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

        // 4. Key for secret field values
        if config.secrets.parse_secrets_key()?.is_some() {
            let source = match config.secrets.secrets_key_path {
                Some(ref path) => check_key_file_permissions(path, "secrets encryption key file")?,
                None => "env var".to_string(),
            };
            parts.push(format!("secrets key ok ({source})"));
        } else if config.server.allow_secrets {
            anyhow::bail!(
                "server.allow_secrets = true requires MYCTX_SECRETS_KEY_FILE or MYCTX_SECRETS_KEY"
            );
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

/// `[2]` Connect PostgreSQL pools and run O(1) fail-closed `boot_self_check` (static roles + empty-GUC/empty-scope RLS + `mcp.*` tables).
#[expect(
    clippy::disallowed_methods,
    reason = "the schema version belongs to no person"
)]
async fn check_postgres_and_rls(config: &Config) -> DoctorCheck {
    let result = async {
        let pools = DbPools::connect(config).await?;
        let check_res = async {
            crate::check_schema_version(pools.main_pool()).await?;
            crate::check_secret_key(config, pools.main_pool()).await?;
            let users = boot_self_check(&pools).await?;
            if config.sources.enabled {
                verify_ingest_schema(&pools).await?;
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
            "connected as myctx_mcp; zero context/vault grants; static roles + fail-closed scoped RLS ok; mcp.* tables ok{ingest_summary}; {users_summary}"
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
///   `initial_store_name` mismatch), `.maintenance.lock` exists (`0600`/`0400`), identity file
///   mode `0400`/`0600`, lists `keys/gen-*.age`, eagerly decrypts & commitment-verifies every
///   allowlisted generation (immediately zeroizing KEKs), and warns on unlisted/out-of-range
///   `gen-*.age`.
/// - `S3Encrypted`: verifies secret file permissions, executes `ListObjectsV2` on `<prefix>/keys/`,
///   eagerly decrypts & verifies every generation against its SHA-256 commitment, and warns on
///   unlisted/retired or out-of-range `gen-<N>.age`.
/// - Emits a prominent warning whenever `default_store` is encrypted (`LocalEncrypted` or
///   `S3Encrypted`) and `files.inline_threshold_bytes > 0`.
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

    if config.files.inline_threshold_bytes > 0
        && config
            .files
            .stores
            .get(&config.files.default_store)
            .is_some_and(StoreConfig::is_encrypted)
    {
        details.push(format!(
            "WARNING: files.inline_threshold_bytes={} > 0 while default_store {:?} is encrypted; \
             small uploads may bypass blob encryption as plaintext PostgreSQL BYTEA \
             (set inline_threshold_bytes = 0)",
            config.files.inline_threshold_bytes, config.files.default_store
        ));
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
    check_local_plaintext_no_encrypted_artifacts(root)?;
    let root_dir = SafeDir::open_root(root, true).with_context(|| {
        format!(
            "directory {} missing, symlinked, or not mode 0700",
            root.display()
        )
    })?;
    let _sha_dir = root_dir.open_child_dir("sha256", true).with_context(|| {
        format!(
            "directory {} missing, symlinked, or not mode 0700",
            root.join("sha256").display()
        )
    })?;
    let _tmp_dir = root_dir.open_child_dir(".tmp", true).with_context(|| {
        format!(
            "directory {} missing, symlinked, or not mode 0700",
            root.join(".tmp").display()
        )
    })?;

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
    check_local_encrypted_no_cas_artifacts(root)?;

    let store_id = store_cfg.encryption.require_store_id()?;
    let root_dir = SafeDir::open_root(root, true).with_context(|| {
        format!(
            "directory {} missing, symlinked, or not mode 0700",
            root.display()
        )
    })?;
    let marker = read_and_validate_marker(&root_dir, store_id, store_name, false)?;
    let keys_dir = root_dir.open_child_dir("keys", true).with_context(|| {
        format!(
            "directory {} missing, symlinked, or not mode 0700",
            root.join("keys").display()
        )
    })?;
    let _blobs_dir = root_dir.open_child_dir("blobs", true).with_context(|| {
        format!(
            "directory {} missing, symlinked, or not mode 0700",
            root.join("blobs").display()
        )
    })?;
    let _tmp_dir = root_dir.open_child_dir(".tmp", true).with_context(|| {
        format!(
            "directory {} missing, symlinked, or not mode 0700 (if restoring from backup while stopped, recreate empty 0700 .tmp owned by the service account)",
            root.join(".tmp").display()
        )
    })?;
    let _lock_check = root_dir
        .open_existing_lock_file(MAINTENANCE_LOCK_FILE, false)
        .with_context(|| {
            format!(
                "missing or invalid {} in {} (expected regular file mode 0600/0400; if restoring from backup while stopped, recreate empty 0600 {} owned by the service account)",
                MAINTENANCE_LOCK_FILE,
                root.display(),
                MAINTENANCE_LOCK_FILE
            )
        })?;

    let mut warnings = Vec::new();
    if &marker.initial_store_name != store_name {
        warnings.push(format!(
            "marker initial_store_name {:?} differs from configured store name {:?} \
             (destructive gc-blobs will fail closed until names align)",
            marker.initial_store_name, store_name
        ));
    }

    let backend = LocalKeyEnvelopeBackend::new(keys_dir);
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

    let client = S3Client::new(store_cfg, creds)
        .with_context(|| format!("failed initializing S3 client for store {store_name:?}"))?;
    let backend = S3KeyEnvelopeBackend::new(client, store_cfg.clone());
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
        let default_scopes_note = if ext.default_scopes.is_empty() {
            String::new()
        } else {
            format!(
                ", default_scopes=[{}]",
                ext.default_scopes.to_strings().join(", ")
            )
        };
        Ok(format!(
            "provider={}, issuer={}, registration={reg_str}, required_scopes=[{}]{default_scopes_note}, introspect={}, allow_secrets={}, public_tool_list={}, host={host} ({https_note}), origins={}",
            ext.provider_id,
            ext.issuer,
            ext.required_scopes.join(", "),
            ext.introspect,
            config.server.allow_secrets,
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
            sources_key: None,
            sources_key_path: None,
            secrets_key: None,
            secrets_key_path: None,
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

        let blob_dir = myctx_blobs::test_helpers::TestTempDir::uncreated("doc-jwks");
        let cfg = build_test_config(
            "https://ctx.example.com",
            &format!("http://{addr}"),
            blob_dir.path(),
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

        let blob_dir = myctx_blobs::test_helpers::TestTempDir::uncreated("doc-empty");
        let cfg = build_test_config(
            "https://ctx.example.com",
            &format!("http://{addr}"),
            blob_dir.path(),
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
        let dir = myctx_blobs::test_helpers::TestTempDir::uncreated("doc-reg");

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
    fn external_as_sanity_and_report_formatting_never_leak_secrets() -> anyhow::Result<()> {
        let dir = myctx_blobs::test_helpers::TestTempDir::uncreated("doc-sanity");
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
    fn check_1_validates_sources_key_and_secret_file_permissions() -> anyhow::Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let dir = myctx_blobs::test_helpers::TestTempDir::new("doc-sources")?;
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
client_id = "myctx-console"

[auth.external_as]
provider = "rauthy"
scopes_supported = ["context:read"]
required_scopes = ["context:read"]

[files]
blob_dir = "{}"

[sources]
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
                sources_key: sources_key.map(SecretString::from),
                sources_key_path,
                secrets_key: None,
                secrets_key_path: None,
                embedding_profiles: Default::default(),
                store_secrets: Default::default(),
            };
            Config::from_toml_and_secrets(&toml, secrets)
        };

        // 1. sources.enabled = true without key -> FAIL
        let c_missing = check_config_and_secrets(&make_cfg(true, None, None)?);
        assert!(!c_missing.passed);
        assert!(c_missing.detail.contains("MYCTX_SOURCES_KEY"));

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
        let c_disabled_perm =
            check_config_and_secrets(&make_cfg(false, Some(valid_hex), Some(src_key_file))?);
        assert!(!c_disabled_perm.passed);
        assert!(
            c_disabled_perm
                .detail
                .contains("sources encryption key file")
        );

        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn doctor_blob_stores_is_strictly_read_only_and_warns_on_inline_threshold_and_keys()
    -> anyhow::Result<()> {
        use std::collections::HashMap;
        use std::os::unix::fs::PermissionsExt as _;

        use age::secrecy::ExposeSecret as _;
        use myctx_blobs::{GenKekEnvelope, encrypt_gen_kek_envelope, init_local_encrypted_store};

        use crate::config::{LOCAL_STORE_MARKER_FILE, StoreSecrets};
        use crate::validated::{AgeRecipient, StoreId};

        let base = myctx_blobs::test_helpers::TestTempDir::new("doc-ro")?;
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
            RecipientPolicy::PqRequired,
        )?;
        let _marker =
            init_local_encrypted_store(&enc_dir, &init_name, store_id, &env_ct, &[]).await?;

        // Write owner-only identity file (0400)
        let id_file = base.join("id.key");
        fs::write(&id_file, id.to_string().expose_secret())?;
        fs::set_permissions(&id_file, fs::Permissions::from_mode(0o400))?;

        let build_multi_cfg = |enc_store_name: &str,
                               inline_threshold: u64,
                               id_path: Option<PathBuf>| {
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
inline_threshold_bytes = {inline_threshold}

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

        // 1. Clean check with `inline_threshold_bytes = 0` passes with ZERO writes in `.tmp/`
        let cfg_clean = build_multi_cfg("orig_enc", 0, Some(id_file.clone()))?;
        let c_clean = check_blob_stores(&cfg_clean).await;
        assert!(c_clean.passed, "expected pass, got: {}", c_clean.detail);
        assert!(c_clean.detail.contains("type=local"));
        assert!(c_clean.detail.contains("type=local(encrypted)"));
        assert!(!c_clean.detail.contains("inline_threshold_bytes"));
        assert_eq!(fs::read_dir(cas_dir.join(".tmp"))?.count(), 0);
        assert_eq!(fs::read_dir(enc_dir.join(".tmp"))?.count(), 0);

        // 2. `inline_threshold_bytes > 0` on encrypted default_store emits prominent WARNING
        let cfg_inline = build_multi_cfg("orig_enc", 4096, Some(id_file.clone()))?;
        let c_inline = check_blob_stores(&cfg_inline).await;
        assert!(
            c_inline.passed,
            "expected pass with warning: {}",
            c_inline.detail
        );
        assert!(
            c_inline
                .detail
                .contains("WARNING: files.inline_threshold_bytes=4096"),
            "missing inline_threshold_bytes warning: {}",
            c_inline.detail
        );

        // 3. Renamed store + unlisted/out-of-range `gen-5.age` emits BOTH warnings
        let unlisted_key = enc_dir.join("keys").join("gen-5.age");
        fs::write(&unlisted_key, b"unlisted")?;
        fs::set_permissions(&unlisted_key, fs::Permissions::from_mode(0o600))?;
        let cfg_renamed = build_multi_cfg("renamed_enc", 0, Some(id_file.clone()))?;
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
        fs::write(cas_dir.join(LOCAL_STORE_MARKER_FILE), b"{}")?;
        let c_downgrade = check_blob_stores(&cfg_clean).await;
        assert!(
            !c_downgrade.passed,
            "encrypted marker inside LocalPlaintext must fail closed"
        );
        fs::remove_file(cas_dir.join(LOCAL_STORE_MARKER_FILE))?;

        // 6. Permissive identity file mode (0644) fails closed
        fs::set_permissions(&id_file, fs::Permissions::from_mode(0o644))?;
        let c_id_perm = check_blob_stores(&cfg_clean).await;
        assert!(!c_id_perm.passed, "0644 identity file must fail doctor");

        Ok(())
    }
}
