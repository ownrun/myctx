use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail};
use uuid::Uuid;

use crate::config::Config;
use crate::db::DbPools;
use crate::oauth::probe_rauthy_jwks;

/// Outcome of one diagnostic check in `lifecontext-mcp doctor`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorCheck {
    pub index: u8,
    pub name: &'static str,
    pub passed: bool,
    pub detail: String,
}

/// Complete 5-point diagnostic report returned by `lifecontext-mcp doctor`.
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

/// Run the full 5-point `lifecontext-mcp doctor` suite from environment configuration.
pub async fn run_doctor() -> DoctorReport {
    let config = match Config::load_from_env() {
        Ok(cfg) => cfg,
        Err(err) => {
            return DoctorReport {
                checks: vec![DoctorCheck {
                    index: 1,
                    name: "Config & Ed25519 signing key",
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

    checks.push(check_config_and_signing_key(config));
    checks.push(check_postgres_and_rls(config).await);
    checks.push(check_blob_dir(config));
    checks.push(check_rauthy_jwks(config).await);
    checks.push(check_oauth_broker_sanity(config));

    DoctorReport { checks }
}

/// `[1]` Validate Ed25519 signing key parsing and strict `0600`/`0400` file permissions if loaded from disk.
pub fn check_config_and_signing_key(config: &Config) -> DoctorCheck {
    let result = (|| -> Result<String> {
        let _signing_key = config.secrets.validate_signing_key()?;
        let perm_note = if let Some(ref path) = config.secrets.oauth_signing_key_path {
            check_signing_key_permissions(path)?
        } else {
            "loaded from env var".to_string()
        };
        let sources_note = if config.sources.enabled {
            let key = config.secrets.parse_sources_key()?;
            if key.is_none() {
                bail!(
                    "sources.enabled = true requires LIFECONTEXT_SOURCES_KEY_FILE or LIFECONTEXT_SOURCES_KEY"
                );
            }
            if let Some(ref path) = config.secrets.sources_key_path {
                let s_perm = check_key_file_permissions(path, "sources encryption key file")?;
                format!("; sources AEAD key ok ({s_perm})")
            } else {
                "; sources AEAD key ok (env var)".to_string()
            }
        } else if config.secrets.sources_key.is_some() || config.secrets.sources_key_path.is_some()
        {
            let _ = config.secrets.parse_sources_key()?;
            if let Some(ref path) = config.secrets.sources_key_path {
                let s_perm = check_key_file_permissions(path, "sources encryption key file")?;
                format!("; sources AEAD key ok ({s_perm}; sources.enabled = false)")
            } else {
                "; sources AEAD key ok (env var; sources.enabled = false)".to_string()
            }
        } else {
            String::new()
        };
        Ok(format!(
            "valid PKCS#8 Ed25519 key ({perm_note}){sources_note}"
        ))
    })();

    match result {
        Ok(detail) => DoctorCheck {
            index: 1,
            name: "Config & Ed25519 signing key",
            passed: true,
            detail,
        },
        Err(err) => DoctorCheck {
            index: 1,
            name: "Config & Ed25519 signing key",
            passed: false,
            detail: err.to_string(),
        },
    }
}

/// Verify that a signing key file on disk is not group- or world-accessible (`0600` or `0400`).
pub fn check_signing_key_permissions(path: &Path) -> Result<String> {
    check_key_file_permissions(path, "signing key file")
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

/// `[2]` Connect PostgreSQL pools and run full fail-closed `boot_self_check` (including `mcp.users`).
async fn check_postgres_and_rls(config: &Config) -> DoctorCheck {
    let result = async {
        let pools = DbPools::connect(config).await?;
        let check_res = async {
            let users = pools.boot_self_check().await?;
            if config.sources.enabled {
                pools.verify_ingest_schema(&users).await?;
            }
            Ok::<_, anyhow::Error>(users)
        }
        .await;
        pools.close().await;
        let users = check_res?;
        let roles: Vec<&str> = users.iter().map(|u| u.db_role.as_str()).collect();
        let users_summary = if roles.is_empty() {
            "0 enabled users in mcp.users (insert rows before first login)".to_string()
        } else {
            format!(
                "{} enabled user(s) in mcp.users verified via SET LOCAL ROLE + whoami()/circles ACL: [{}]",
                roles.len(),
                roles.join(", ")
            )
        };
        let ingest_summary = if config.sources.enabled {
            "; ingest schema rw + isolation ok"
        } else {
            ""
        };
        Ok::<String, anyhow::Error>(format!(
            "connected as lifecontext_mcp; zero context/vault grants; mcp.refresh_tokens rw + mcp.users ro ok{ingest_summary}; {users_summary}"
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
            // Display top-level error chain cleanly without ever exposing secrets or DSNs.
            detail: format!("{err:#}"),
        },
    }
}

/// `[3]` Verify `blob_dir` (`sha256/` and `.tmp/`), `0700` permissions, and writable probe in `.tmp`.
pub fn check_blob_dir(config: &Config) -> DoctorCheck {
    let result = (|| -> Result<String> {
        let root = &config.files.blob_dir;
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
    })();

    match result {
        Ok(detail) => DoctorCheck {
            index: 3,
            name: "Blob store directory",
            passed: true,
            detail,
        },
        Err(err) => DoctorCheck {
            index: 3,
            name: "Blob store directory",
            passed: false,
            detail: err.to_string(),
        },
    }
}

/// `[4]` Probe Rauthy's `/auth/v1/oidc/certs` JWKS endpoint with loopback proxy headers.
pub async fn check_rauthy_jwks(config: &Config) -> DoctorCheck {
    match probe_rauthy_jwks(config).await {
        Ok(key_count) => DoctorCheck {
            index: 4,
            name: "Rauthy JWKS reachability",
            passed: true,
            detail: format!("fetched {key_count} JWK key(s)"),
        },
        Err(err) => DoctorCheck {
            index: 4,
            name: "Rauthy JWKS reachability",
            passed: false,
            detail: format!("{err:#}"),
        },
    }
}

/// `[5]` Verify OAuth broker public URL, host/origins, and configured clients.
pub fn check_oauth_broker_sanity(config: &Config) -> DoctorCheck {
    let result = (|| -> Result<String> {
        let base = config.server.public_base_url_trimmed();
        let host = config.server.public_host()?;
        let rmcp_origins = config.auth.rmcp_allowed_origins()?;
        let https_note = if base.starts_with("https://") {
            "HTTPS"
        } else {
            "WARNING: non-HTTPS public_base_url (expected https:// in production)"
        };

        let clients_desc = if config.auth.clients.is_empty() {
            "dcr-only".to_string()
        } else {
            let client_ids: Vec<&str> = config
                .auth
                .clients
                .iter()
                .map(|c| c.client_id.as_str())
                .collect();
            format!("[{}]+dcr", client_ids.join(", "))
        };

        Ok(format!(
            "host={host} ({https_note}), origins={}, clients={clients_desc}",
            rmcp_origins.len(),
        ))
    })();

    match result {
        Ok(detail) => DoctorCheck {
            index: 5,
            name: "OAuth broker sanity",
            passed: true,
            detail,
        },
        Err(err) => DoctorCheck {
            index: 5,
            name: "OAuth broker sanity",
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
    use base64::Engine as _;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use secrecy::SecretString;
    use tokio::net::TcpListener;

    use super::*;
    use crate::config::RuntimeSecrets;

    fn test_pem_bytes() -> String {
        let key = ed25519_dalek::SigningKey::from_bytes(&[19u8; 32]);
        let mut der = [0u8; 48];
        der[..16].copy_from_slice(&[
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ]);
        der[16..].copy_from_slice(&key.to_bytes());
        format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            STANDARD.encode(der)
        )
    }

    fn build_test_config(
        public_base_url: &str,
        rauthy_internal_url: &str,
        blob_dir: &Path,
        key_path: Option<std::path::PathBuf>,
    ) -> anyhow::Result<Config> {
        let toml = format!(
            r#"
[server]
bind_addr = "127.0.0.1:8090"
public_base_url = "{public_base_url}"

[auth]
rauthy_public_issuer = "https://id.ts.example.com/auth/v1"
rauthy_internal_url = "{rauthy_internal_url}"
rauthy_client_id = "lifecontext-mcp"
allowed_origins = ["https://claude.ai", "https://grok.com"]

[[auth.clients]]
client_id = "claude-lifecontext"
actor = "claude-mcp"
redirect_uris = ["https://claude.ai/api/mcp/auth_callback"]

[[auth.clients]]
client_id = "grok-lifecontext"
actor = "grok-mcp"
redirect_uris = ["https://grok.com/connectors-oauth-exchange-code"]

[files]
blob_dir = "{}"
"#,
            blob_dir.display()
        );

        let secrets = RuntimeSecrets {
            db_url: SecretString::from(
                "postgres://lifecontext_mcp:supersecret@127.0.0.1:5432/context".to_string(),
            ),
            oauth_signing_key_pem: SecretString::from(test_pem_bytes()),
            oauth_signing_key_path: key_path,
            sources_key: None,
            sources_key_path: None,
        };
        Config::from_toml_and_secrets(&toml, secrets)
    }

    #[tokio::test]
    async fn probe_rauthy_jwks_verifies_headers_and_key_count() -> anyhow::Result<()> {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();

        let k1 = ed25519_dalek::SigningKey::from_bytes(&[1u8; 32]);
        let k2 = ed25519_dalek::SigningKey::from_bytes(&[2u8; 32]);
        let x1 = URL_SAFE_NO_PAD.encode(k1.verifying_key().as_bytes());
        let x2 = URL_SAFE_NO_PAD.encode(k2.verifying_key().as_bytes());

        let app = Router::new().route(
            "/auth/v1/oidc/certs",
            get(move |headers: HeaderMap| {
                let x1 = x1.clone();
                let x2 = x2.clone();
                async move {
                    assert_eq!(
                        headers.get(header::HOST).and_then(|v| v.to_str().ok()),
                        Some("id.ts.example.com")
                    );
                    assert_eq!(
                        headers.get("X-Forwarded-Proto").and_then(|v| v.to_str().ok()),
                        Some("https")
                    );
                    assert_eq!(
                        headers.get("X-Forwarded-For").and_then(|v| v.to_str().ok()),
                        Some("127.0.0.1")
                    );
                    Json(serde_json::json!({
                        "keys": [
                            { "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig", "kid": "k1", "x": x1 },
                            { "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig", "kid": "k2", "x": x2 }
                        ]
                    }))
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
            None,
        )?;
        let count = probe_rauthy_jwks(&cfg).await?;
        assert_eq!(count, 2);

        let check = check_rauthy_jwks(&cfg).await;
        assert!(check.passed);
        assert!(check.detail.contains("2 JWK key(s)"));

        task.abort();
        Ok(())
    }

    #[tokio::test]
    async fn probe_rauthy_jwks_rejects_empty_keyset() -> anyhow::Result<()> {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();

        let app = Router::new().route(
            "/auth/v1/oidc/certs",
            get(|| async { Json(serde_json::json!({ "keys": [] })) }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let task = tokio::spawn(async move { axum::serve(listener, app).await });

        let blob_dir = std::env::temp_dir().join(format!("lc-doc-empty-{}", Uuid::now_v7()));
        let cfg = build_test_config(
            "https://ctx.example.com",
            &format!("http://{addr}"),
            &blob_dir,
            None,
        )?;
        assert!(probe_rauthy_jwks(&cfg).await.is_err());

        let check = check_rauthy_jwks(&cfg).await;
        assert!(!check.passed);
        task.abort();
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn signing_key_permission_check_enforces_0600_or_0400() -> anyhow::Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("lc-doc-perm-{}", Uuid::now_v7()));
        fs::create_dir_all(&dir)?;
        let key_file = dir.join("oauth_ed25519.pem");
        fs::write(&key_file, test_pem_bytes())?;

        fs::set_permissions(&key_file, fs::Permissions::from_mode(0o600))?;
        assert!(check_signing_key_permissions(&key_file).is_ok());

        fs::set_permissions(&key_file, fs::Permissions::from_mode(0o400))?;
        assert!(check_signing_key_permissions(&key_file).is_ok());

        fs::set_permissions(&key_file, fs::Permissions::from_mode(0o644))?;
        assert!(check_signing_key_permissions(&key_file).is_err());

        fs::set_permissions(&key_file, fs::Permissions::from_mode(0o640))?;
        assert!(check_signing_key_permissions(&key_file).is_err());

        let cfg = build_test_config(
            "https://ctx.example.com",
            "http://127.0.0.1:8085",
            &dir,
            Some(key_file.clone()),
        )?;
        assert!(!check_config_and_signing_key(&cfg).passed);

        fs::set_permissions(&key_file, fs::Permissions::from_mode(0o600))?;
        assert!(check_config_and_signing_key(&cfg).passed);

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn oauth_broker_sanity_and_report_formatting_never_leak_secrets() -> anyhow::Result<()> {
        let dir = std::env::temp_dir().join(format!("lc-doc-sanity-{}", Uuid::now_v7()));
        let https_cfg = build_test_config(
            "https://ctx.example.com",
            "http://127.0.0.1:8085",
            &dir,
            None,
        )?;
        let c_https = check_oauth_broker_sanity(&https_cfg);
        assert!(c_https.passed);
        assert!(c_https.detail.contains("HTTPS"));
        assert!(c_https.detail.contains("claude-lifecontext"));
        assert!(c_https.detail.contains("grok-lifecontext"));

        let http_cfg =
            build_test_config("http://127.0.0.1:8090", "http://127.0.0.1:8085", &dir, None)?;
        let c_http = check_oauth_broker_sanity(&http_cfg);
        assert!(c_http.passed);
        assert!(c_http.detail.contains("WARNING: non-HTTPS"));

        let mut dcr_only_cfg = https_cfg.clone();
        dcr_only_cfg.auth.clients.clear();
        let c_dcr = check_oauth_broker_sanity(&dcr_only_cfg);
        assert!(c_dcr.passed);
        assert!(c_dcr.detail.contains("clients=dcr-only"));

        let report = DoctorReport {
            checks: vec![check_config_and_signing_key(&https_cfg), c_https],
        };
        let rendered = report.format_report();
        assert!(rendered.contains("[PASS] [1]"));
        assert!(rendered.contains("[PASS] [5]"));
        assert!(!rendered.contains("supersecret"));
        assert!(!rendered.contains("BEGIN PRIVATE KEY"));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn check_1_validates_sources_key_when_enabled_and_when_set_while_disabled() -> anyhow::Result<()>
    {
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

[auth]
rauthy_public_issuer = "https://id.ts.example.com/auth/v1"
rauthy_internal_url = "http://127.0.0.1:8085"
rauthy_client_id = "lifecontext-mcp"
allowed_origins = ["https://claude.ai"]

[[auth.clients]]
client_id = "claude-lifecontext"
actor = "claude-mcp"
redirect_uris = ["https://claude.ai/api/mcp/auth_callback"]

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
                oauth_signing_key_pem: SecretString::from(test_pem_bytes()),
                oauth_signing_key_path: None,
                sources_key: sources_key.map(SecretString::from),
                sources_key_path,
            };
            Config::from_toml_and_secrets(&toml, secrets)
        };

        // 1. sources.enabled = true without key -> FAIL
        let c_missing = check_config_and_signing_key(&make_cfg(true, None, None)?);
        assert!(!c_missing.passed);
        assert!(c_missing.detail.contains("LIFECONTEXT_SOURCES_KEY"));

        // 2. sources.enabled = true with 0644 key file -> FAIL with accurate label (not "signing key file")
        fs::set_permissions(&src_key_file, fs::Permissions::from_mode(0o644))?;
        let c_bad_perm = check_config_and_signing_key(&make_cfg(
            true,
            Some(valid_hex.clone()),
            Some(src_key_file.clone()),
        )?);
        assert!(!c_bad_perm.passed);
        assert!(
            c_bad_perm.detail.contains("sources encryption key file"),
            "unexpected detail: {}",
            c_bad_perm.detail
        );
        assert!(!c_bad_perm.detail.contains("signing key file"));

        // 3. sources.enabled = true with 0600 key file -> PASS
        fs::set_permissions(&src_key_file, fs::Permissions::from_mode(0o600))?;
        let c_ok = check_config_and_signing_key(&make_cfg(
            true,
            Some(valid_hex.clone()),
            Some(src_key_file.clone()),
        )?);
        assert!(c_ok.passed, "expected pass, got: {}", c_ok.detail);
        assert!(c_ok.detail.contains("sources AEAD key ok"));

        // 4. sources.enabled = false with INVALID sources_key -> FAIL (matches serve)
        let c_disabled_bad = check_config_and_signing_key(&make_cfg(
            false,
            Some("not-a-valid-key".to_string()),
            None,
        )?);
        assert!(!c_disabled_bad.passed);

        // 5. sources.enabled = false with 0644 sources_key_path -> FAIL
        fs::set_permissions(&src_key_file, fs::Permissions::from_mode(0o644))?;
        let c_disabled_perm = check_config_and_signing_key(&make_cfg(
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
