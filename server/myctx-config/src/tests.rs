use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use myctx_age_keys::{AgeIdentities, AgeRecipient, ClassicalKeys, new_identity};
use myctx_blobs::options::{S3AccessKeyId, S3Credentials, S3SecretAccessKey};
use myctx_search::options::EmbeddingMode;
use myctx_secret::SecretText;
use myctx_types::{AuthScope, StoreId, StoreName};
use rstest::rstest;

use super::*;
use crate::files::local_paths_overlap_with_case;
use crate::limits::ProviderPartBytes;
use crate::secrets::{
    find_main_key, load_runtime_secrets_with, missing_main_key_file_with, resolve_all_store_secrets,
};

/// A file as the server requires it. Returns its path.
fn secret_file(dir: &tempfile::TempDir, name: &str, text: &str) -> Result<String> {
    let path = dir.path().join(name);
    fs::write(&path, text)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(path.to_str().context("path")?.to_owned())
}

pub(crate) fn test_identities() -> Result<AgeIdentities> {
    let (private, _public) = new_identity()?;
    Ok(AgeIdentities::parse(
        private.as_ref(),
        ClassicalKeys::Refused,
    )?)
}

/// The public keys tell which private ones were loaded.
fn public_keys(identities: Option<&AgeIdentities>) -> Result<Vec<AgeRecipient>> {
    Ok(identities.context("no private keys")?.recipients()?)
}

/// Stores that only take post-quantum keys.
fn encrypted_stores(names: &[&StoreName]) -> BTreeMap<StoreName, ClassicalKeys> {
    names
        .iter()
        .map(|name| ((*name).clone(), ClassicalKeys::Refused))
        .collect()
}

fn minimal_secrets() -> RuntimeSecrets {
    RuntimeSecrets {
        db_url: "postgres://myctx_mcp:pw@127.0.0.1:5432/context".into(),
        oidc_client_secrets: HashMap::new(),
        introspection_client_secret: None,
        main_key: None,
        embedding_profiles: Default::default(),
        store_secrets: HashMap::new(),
    }
}

#[test]
fn single_provider_shorthand_and_defaults_parse() -> Result<()> {
    let toml = r#"
[server]
public_base_url = "https://ctx.example.com/"

[auth.provider]
id = "rauthy"
display_name = "Rauthy"
issuer = "https://auth.example.com/auth/v1/"
client_id = "myctx-console"
scopes = ["openid", "profile", "email", "groups"]
registration = "group"
allowed_groups = ["myctx"]
"#;
    let cfg = Config::from_toml_and_secrets(toml, minimal_secrets())?;
    assert_eq!(
        cfg.server.public_base_url_trimmed(),
        "https://ctx.example.com"
    );
    assert!(!cfg.server.public_tool_list);
    assert_eq!(
        cfg.server.canonical_allowed_origins().len(),
        DEFAULT_ALLOWED_ORIGINS.len()
    );
    assert_eq!(cfg.auth.providers.len(), 1);
    assert_eq!(cfg.auth.providers[0].id_str(), "rauthy");
    assert_eq!(
        cfg.auth.providers[0].issuer_trimmed(),
        "https://auth.example.com/auth/v1"
    );
    assert_eq!(cfg.auth.providers[0].client_auth, ClientAuthMethod::None);
    assert_eq!(
        cfg.auth.providers[0].registration,
        ProviderRegistrationMode::Group
    );
    assert_eq!(cfg.auth.providers[0].groups_claim, "groups");
    assert_eq!(cfg.auth.external_as.provider_id.as_str(), "rauthy");
    assert_eq!(
        cfg.auth.external_as.issuer.as_str(),
        "https://auth.example.com/auth/v1"
    );
    assert_eq!(
        cfg.auth.external_as.scopes_supported,
        vec!["context:read", "context:write"]
    );
    assert_eq!(cfg.auth.external_as.required_scopes, vec!["context:read"]);
    assert_eq!(
        cfg.auth.sessions.idle_ttl.into_inner(),
        Duration::from_secs(604_800)
    );
    assert_eq!(
        cfg.auth.sessions.absolute_ttl.into_inner(),
        Duration::from_secs(2_592_000)
    );
    assert_eq!(
        cfg.auth.sessions.eligibility_recheck_ttl.into_inner(),
        Duration::from_secs(86_400)
    );
    assert_eq!(
        cfg.auth.sessions.fresh_auth_ttl.into_inner(),
        Duration::from_secs(600)
    );
    Ok(())
}

#[test]
fn server_origins_none_and_additional_work() -> Result<()> {
    let toml = r#"
[server]
public_base_url = "http://localhost:8090"

[server.origins]
base = "none"
additional = ["https://app.example.com/", "https://app.example.com:443"]

[auth.provider]
issuer = "http://localhost:8085/auth/v1"
client_id = "myctx-console"
internal_url = "http://rauthy:8085"
forward_public_host = true
"#;
    let cfg = Config::from_toml_and_secrets(toml, minimal_secrets())?;
    assert_eq!(
        cfg.server.canonical_allowed_origins(),
        &["https://app.example.com".to_string()]
    );
    assert_eq!(
        cfg.server.rmcp_allowed_origins()?,
        vec!["https://app.example.com:443".to_string()]
    );
    assert_eq!(cfg.auth.providers[0].id_str(), DEFAULT_OIDC_PROVIDER_ID);
    assert_eq!(
        cfg.auth.providers[0].internal_url_trimmed(),
        Some("http://rauthy:8085")
    );
    assert!(cfg.auth.providers[0].forward_public_host);
    Ok(())
}

#[test]
fn rejects_all_removed_legacy_fields() {
    let legacy_cases = [
        // [admin] removed
        r#"
[server]
public_base_url = "https://ctx.example.com"
[auth.provider]
issuer = "https://auth.example.com/auth/v1"
client_id = "lc"
[admin]
web_ui_enabled = false
"#,
        // server.state_dir removed
        r#"
[server]
public_base_url = "https://ctx.example.com"
state_dir = "/tmp/lc"
[auth.provider]
issuer = "https://auth.example.com/auth/v1"
client_id = "lc"
"#,
        // [auth.oidc] removed
        r#"
[server]
public_base_url = "https://ctx.example.com"
[auth.oidc]
issuer = "https://auth.example.com/auth/v1"
client_id = "lc"
"#,
        // rauthy_* removed
        r#"
[server]
public_base_url = "https://ctx.example.com"
[auth]
rauthy_public_issuer = "https://auth.example.com/auth/v1"
"#,
        // dcr_enabled removed
        r#"
[server]
public_base_url = "https://ctx.example.com"
[auth]
dcr_enabled = true
[auth.provider]
issuer = "https://auth.example.com/auth/v1"
client_id = "lc"
"#,
        // connectors.session_ttl_secs removed
        r#"
[server]
public_base_url = "https://ctx.example.com"
[auth.provider]
issuer = "https://auth.example.com/auth/v1"
client_id = "lc"
[connectors]
session_ttl_secs = 3600
"#,
        // auto_provision removed
        r#"
[server]
public_base_url = "https://ctx.example.com"
[auth.provider]
issuer = "https://auth.example.com/auth/v1"
client_id = "lc"
auto_provision = true
"#,
        // both [auth.provider] and [[auth.providers]]
        r#"
[server]
public_base_url = "https://ctx.example.com"
[auth.provider]
issuer = "https://auth.example.com/auth/v1"
client_id = "lc"
[[auth.providers]]
id = "other"
issuer = "https://other.example.com"
client_id = "lc"
"#,
    ];

    legacy_cases.iter().enumerate().for_each(|(idx, toml)| {
        assert!(
            Config::from_toml_and_secrets(toml, minimal_secrets()).is_err(),
            "legacy case #{idx} should have been rejected"
        );
    });
}

#[test]
fn client_auth_and_introspection_secret_rules_fail_closed() -> Result<()> {
    // client_auth = "none" with client_secret_env -> error
    let none_with_env = r#"
[server]
public_base_url = "https://ctx.example.com"
[auth.provider]
id = "rauthy"
issuer = "https://auth.example.com/auth/v1"
client_id = "lc"
client_auth = "none"
client_secret_env = "MYCTX_RAUTHY_SECRET"
"#;
    assert!(Config::from_toml_and_secrets(none_with_env, minimal_secrets()).is_err());

    // client_auth = "client_secret_basic" without client_secret_env -> error
    let basic_no_env = r#"
[server]
public_base_url = "https://ctx.example.com"
[auth.provider]
id = "rauthy"
issuer = "https://auth.example.com/auth/v1"
client_id = "lc"
client_auth = "client_secret_basic"
"#;
    assert!(Config::from_toml_and_secrets(basic_no_env, minimal_secrets()).is_err());

    // client_auth = "client_secret_basic" with client_secret_env loads secret or fails closed
    let basic_ok = r#"
[server]
public_base_url = "https://ctx.example.com"
[auth.provider]
id = "rauthy"
issuer = "https://auth.example.com/auth/v1"
client_id = "lc"
client_auth = "client_secret_basic"
client_secret_env = "MYCTX_RAUTHY_SECRET"
"#;
    let cfg = Config::from_toml_and_secrets(basic_ok, minimal_secrets())?;
    // Missing secret must fail in load_for_auth_with AND verify_runtime_prereqs.
    let without_secret = |auth: &AuthConfig| {
        let loaded =
            load_runtime_secrets_with(auth, &[], &BTreeMap::new(), EmbeddingMode::Off, |k| {
                (k == "MYCTX_DB_URL")
                    .then(|| "postgres://myctx_mcp:pw@127.0.0.1/context".to_string())
            });
        loaded.err().map(|err| format!("{err:#}"))
    };
    // The name of the variable can be the secret itself, entered in the wrong place.
    let names_only_the_setting = |error: Option<String>, setting: &str, entered: &str| {
        error.is_some_and(|error| error.contains(setting) && !error.contains(entered))
    };
    assert!(names_only_the_setting(
        without_secret(&cfg.auth),
        "client_secret_env",
        "MYCTX_RAUTHY_SECRET"
    ));
    assert!(cfg.verify_runtime_prereqs().is_err());

    let loaded = load_runtime_secrets_with(
        &cfg.auth,
        &[],
        &BTreeMap::new(),
        EmbeddingMode::Off,
        |k| match k {
            "MYCTX_DB_URL" => Some("postgres://myctx_mcp:pw@127.0.0.1/context".to_string()),
            "MYCTX_RAUTHY_SECRET" => Some("super-secret".to_string()),
            _ => None,
        },
    )?;
    assert_eq!(
        loaded.oidc_client_secret("rauthy").map(SecretText::expose),
        Some("super-secret")
    );

    // introspect = true requires client_id & client_secret_env
    let introspect_bad = r#"
[server]
public_base_url = "https://ctx.example.com"
[auth.provider]
id = "rauthy"
issuer = "https://auth.example.com/auth/v1"
client_id = "lc"
[auth.external_as]
provider = "rauthy"
introspect = true
"#;
    assert!(Config::from_toml_and_secrets(introspect_bad, minimal_secrets()).is_err());

    let introspect_ok = r#"
[server]
public_base_url = "https://ctx.example.com"
[auth.provider]
id = "rauthy"
issuer = "https://auth.example.com/auth/v1"
client_id = "lc"
[auth.external_as]
provider = "rauthy"
introspect = true
introspection_url = "https://auth.example.com/auth/v1/oidc/introspect"
introspection_client_id = "lc-rs"
introspection_client_secret_env = "MYCTX_INTROSPECT_SECRET"
"#;
    let cfg_i = Config::from_toml_and_secrets(introspect_ok, minimal_secrets())?;
    assert!(cfg_i.auth.external_as.introspect);
    assert!(cfg_i.verify_runtime_prereqs().is_err());
    assert!(names_only_the_setting(
        without_secret(&cfg_i.auth),
        "introspection_client_secret_env",
        "MYCTX_INTROSPECT_SECRET"
    ));
    Ok(())
}

#[test]
fn registration_external_as_scopes_and_sessions_fail_closed() -> Result<()> {
    let make = |issuer: &str, provider_extra: &str, extra: &str| -> String {
        format!(
            r#"
[server]
public_base_url = "https://ctx.example.com"

[auth.provider]
id = "idp"
issuer = "{issuer}"
client_id = "lc"
{provider_extra}

{extra}
"#
        )
    };

    // registration = "group" requires non-empty allowed_groups.
    assert!(
        Config::from_toml_and_secrets(
            &make(
                "https://auth.example.com/auth/v1",
                r#"registration = "group""#,
                ""
            ),
            minimal_secrets()
        )
        .is_err()
    );

    // registration = "anyone" rejects all well-known public consumer issuers.
    [
        "https://accounts.google.com",
        "https://appleid.apple.com",
        "https://github.com",
        "https://login.microsoftonline.com/common",
        "https://login.microsoftonline.com/consumers/v2.0",
        "https://login.microsoftonline.com/organizations/v2.0",
    ]
    .into_iter()
    .for_each(|bad_issuer| {
        assert!(
            Config::from_toml_and_secrets(
                &make(bad_issuer, r#"registration = "anyone""#, ""),
                minimal_secrets()
            )
            .is_err(),
            "expected {bad_issuer} to fail under registration = anyone"
        );
    });

    // console:full forbidden in scopes_supported and required_scopes.
    assert!(
        Config::from_toml_and_secrets(
            &make(
                "https://auth.example.com/auth/v1",
                "",
                r#"
[auth.external_as]
scopes_supported = ["context:read", "console:full"]
required_scopes = ["context:read"]
"#
            ),
            minimal_secrets()
        )
        .is_err()
    );

    // Legacy/unknown scope name rejected in external_as.
    assert!(
        Config::from_toml_and_secrets(
            &make(
                "https://auth.example.com/auth/v1",
                "",
                r#"
[auth.external_as]
scopes_supported = ["myctx"]
required_scopes = ["myctx"]
"#
            ),
            minimal_secrets()
        )
        .is_err()
    );

    // Bare write-only required_scopes rejected.
    assert!(
        Config::from_toml_and_secrets(
            &make(
                "https://auth.example.com/auth/v1",
                "",
                r#"
[auth.external_as]
scopes_supported = ["context:read", "context:write"]
required_scopes = ["context:write"]
"#
            ),
            minimal_secrets()
        )
        .is_err()
    );

    // required_scopes must be subset of scopes_supported.
    assert!(
        Config::from_toml_and_secrets(
            &make(
                "https://auth.example.com/auth/v1",
                "",
                r#"
[auth.external_as]
scopes_supported = ["context:read"]
required_scopes = ["context:read", "context:write"]
"#
            ),
            minimal_secrets()
        )
        .is_err()
    );

    // Session TTL invariants fail closed.
    [
        "[auth.sessions]\nidle_ttl = \"0s\"",
        "[auth.sessions]\nidle_ttl = \"100s\"\nabsolute_ttl = \"50s\"",
        "[auth.sessions]\nfresh_auth_ttl = \"0s\"",
        "[auth.sessions]\neligibility_recheck_ttl = \"120d\"",
    ]
    .into_iter()
    .for_each(|bad_sessions| {
        assert!(
            Config::from_toml_and_secrets(
                &make("https://auth.example.com/auth/v1", "", bad_sessions),
                minimal_secrets()
            )
            .is_err(),
            "expected {bad_sessions} to fail"
        );
    });

    // Valid multi-provider selecting provider #2 as external_as.
    let multi = r#"
[server]
public_base_url = "https://ctx.example.com"

[[auth.providers]]
id = "google"
issuer = "https://accounts.google.com"
client_id = "lc-google"
registration = "invite_only"

[[auth.providers]]
id = "rauthy"
issuer = "https://auth.example.com/auth/v1"
client_id = "lc-rauthy"
registration = "group"
groups_claim = "realm_access.roles"
allowed_groups = ["myctx"]
backchannel_logout = true
rp_initiated_logout = true

[auth.external_as]
provider = "rauthy"
scopes_supported = ["openid", "profile", "email", "groups", "context:read", "context:write", "vault:read", "vault:write", "offline_access"]
required_scopes = ["context:read", "context:write"]
"#;
    let cfg = Config::from_toml_and_secrets(multi, minimal_secrets())?;
    assert_eq!(cfg.auth.providers.len(), 2);
    assert_eq!(cfg.auth.external_as_provider().id_str(), "rauthy");
    assert!(cfg.auth.external_as_provider().backchannel_logout);
    assert!(cfg.auth.external_as_provider().rp_initiated_logout);
    Ok(())
}

#[test]
fn inline_config_overrides_the_image_path_without_falling_back_on_invalid_input() -> Result<()> {
    let file = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../self-hosting/config.toml"
    );
    let from_file = Config::read_config_from(Err(std::env::VarError::NotPresent), file.into())?;
    assert_eq!(from_file.source, file);
    assert_eq!(from_file.contents, fs::read_to_string(file)?);
    let inline = Config::read_config_from(Ok(from_file.contents.clone()), "missing.toml".into())?;
    assert_eq!(inline.source, "MYCTX_CONFIG_TOML");
    assert_eq!(inline.contents, from_file.contents);
    assert!(matches!(
        Config::read_config_from(Ok(" ".into()), file.into()),
        Err(ConfigReadError::EmptyInline)
    ));
    assert!(matches!(
        Config::read_config_from(
            Err(std::env::VarError::NotUnicode("invalid".into())),
            file.into()
        ),
        Err(ConfigReadError::NonUnicodeInline)
    ));
    Ok(())
}

#[test]
fn missing_config_preserves_file_path_and_io_error() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let missing = tmp.path().join("absent.toml").display().to_string();
    assert!(matches!(
        Config::read_config_from(Err(std::env::VarError::NotPresent), missing.clone()),
        Err(ConfigReadError::File { path, source })
            if path == missing && source.kind() == io::ErrorKind::NotFound
    ));
    Ok(())
}

#[test]
fn config_path_resolution_uses_only_myctx_config() {
    assert_eq!(
        resolve_config_path_with(
            |k| (k == "MYCTX_CONFIG").then(|| "  /custom/config.toml ".to_string()),
            DEFAULT_CONFIG_PATH
        ),
        "/custom/config.toml"
    );
    assert_eq!(
        resolve_config_path_with(
            |k| (k == "MYCTX_MCP_CONFIG").then(|| "/legacy/mcp.toml".to_string()),
            DEFAULT_CONFIG_PATH
        ),
        DEFAULT_CONFIG_PATH
    );
}

#[test]
fn shipped_example_configs_and_rauthy_bootstrap_are_valid() -> Result<()> {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");

    // 1. Primary example config (`self-hosting/config.toml`) must parse unconditionally.
    let main_example_path = repo_root.join("self-hosting/config.toml");
    let main_toml = fs::read_to_string(&main_example_path)
        .with_context(|| format!("missing {}", main_example_path.display()))?;
    let main_cfg = Config::from_toml_and_secrets(&main_toml, minimal_secrets())?;
    assert_eq!(main_cfg.auth.external_as.provider_id.as_str(), "rauthy");
    assert_eq!(
        main_cfg.auth.external_as.required_scopes,
        vec!["context:read".to_string()]
    );
    assert_eq!(
        main_cfg.auth.external_as_provider().registration,
        ProviderRegistrationMode::Group
    );
    assert_eq!(
        main_cfg.auth.external_as_provider().allowed_groups,
        vec!["myctx".to_string()]
    );

    // 2. Rauthy external-AS integration config + bootstrap JSON files must parse and cross-check.
    let rauthy_dir = repo_root.join("demo");
    let rauthy_toml_path = rauthy_dir.join("myctx.toml");
    let rauthy_toml = fs::read_to_string(&rauthy_toml_path)
        .with_context(|| format!("missing {}", rauthy_toml_path.display()))?;
    let rauthy_cfg = Config::from_toml_and_secrets(&rauthy_toml, minimal_secrets())?;
    assert_eq!(
        rauthy_cfg.auth.external_as.required_scopes.join(" "),
        "context:read context:write"
    );
    let provider = rauthy_cfg.auth.external_as_provider();
    assert_eq!(provider.id_str(), "rauthy");
    assert_eq!(provider.registration, ProviderRegistrationMode::Group);
    assert_eq!(provider.allowed_groups, vec!["myctx".to_string()]);
    assert!(provider.backchannel_logout);
    assert!(provider.rp_initiated_logout);

    let scopes_json: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(rauthy_dir.join("bootstrap/scopes.json"))
            .context("missing bootstrap/scopes.json")?,
    )?;
    let scope_names: Vec<&str> = scopes_json
        .as_array()
        .context("scopes.json must be an array")?
        .iter()
        .map(|item| item["name"].as_str().context("scope entry missing name"))
        .collect::<Result<_>>()?;
    scope_names.iter().for_each(|scope| {
        assert!(
            AuthScope::parse_external(scope).is_some(),
            "bootstrap/scopes.json contains non-canonical scope {scope:?}"
        );
    });
    rauthy_cfg
        .auth
        .external_as
        .scopes_supported
        .iter()
        .for_each(|supported| {
            if AuthScope::parse_external(supported).is_some() {
                assert!(
                    scope_names.contains(&supported.as_str()),
                    "myctx.toml scope {supported:?} missing from bootstrap/scopes.json"
                );
            }
        });

    let clients_json: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(rauthy_dir.join("bootstrap/clients.json"))
            .context("missing bootstrap/clients.json")?,
    )?;
    let console_client = clients_json
        .as_array()
        .context("clients.json must be an array")?
        .iter()
        .find(|c| c["id"].as_str() == Some(provider.client_id.as_str()))
        .context("clients.json missing myctx-console client")?;
    let expected_cb = format!(
        "{}/oauth/callback",
        rauthy_cfg.server.public_base_url_trimmed()
    );
    let redirect_uris = console_client["redirect_uris"]
        .as_array()
        .context("redirect_uris array")?;
    assert!(
        redirect_uris.iter().any(|uri| uri == &expected_cb),
        "clients.json redirect_uris missing {expected_cb}"
    );
    let bcl_uri = console_client["backchannel_logout_uri"]
        .as_str()
        .context("clients.json missing backchannel_logout_uri")?;
    assert!(
        bcl_uri.ends_with("/oauth/backchannel-logout/rauthy"),
        "unexpected backchannel_logout_uri: {bcl_uri}"
    );

    let groups_json: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(rauthy_dir.join("bootstrap/groups.json"))
            .context("missing bootstrap/groups.json")?,
    )?;
    let group_names: Vec<&str> = groups_json
        .as_array()
        .context("groups.json must be an array")?
        .iter()
        .filter_map(|g| g["name"].as_str())
        .collect();
    provider.allowed_groups.iter().for_each(|required_group| {
        assert!(
            group_names.contains(&required_group.as_str()),
            "bootstrap/groups.json missing allowed group {required_group:?}"
        );
    });

    let users_json: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(rauthy_dir.join("bootstrap/users.json"))
            .context("missing bootstrap/users.json")?,
    )?;
    let users = users_json
        .as_array()
        .context("users.json must be an array")?;
    assert!(
        users.iter().any(|u| {
            u["enabled"].as_bool() == Some(true)
                && u["email_verified"].as_bool() == Some(true)
                && u["groups"]
                    .as_array()
                    .is_some_and(|gs| gs.iter().any(|g| g.as_str() == Some("myctx")))
        }),
        "bootstrap/users.json must include an enabled verified member of group myctx"
    );
    assert!(
        users.iter().any(|u| {
            u["enabled"].as_bool() == Some(true)
                && u["groups"]
                    .as_array()
                    .is_some_and(|gs| !gs.iter().any(|g| g.as_str() == Some("myctx")))
        }),
        "bootstrap/users.json must include an enabled outsider without group myctx"
    );
    Ok(())
}

fn base_toml(extra: &str) -> String {
    format!(
        r#"
[server]
public_base_url = "https://ctx.example.com"

[auth.provider]
id = "rauthy"
issuer = "https://auth.example.com/auth/v1"
client_id = "myctx-console"

[auth.external_as]
provider = "rauthy"
scopes_supported = ["context:read", "context:write", "vault:read", "vault:write"]
required_scopes = ["context:read"]
{extra}
"#
    )
}

fn s3_test_secrets(stores: &[&str]) -> anyhow::Result<RuntimeSecrets> {
    let mut secrets = minimal_secrets();
    stores.iter().try_for_each(|name| {
        let store_name = StoreName::try_new(*name)?;
        secrets.store_secrets.insert(
            store_name,
            StoreSecrets {
                s3: Some(S3Credentials {
                    access_key_id: S3AccessKeyId::new("AKIAEXAMPLE".into()),
                    secret_access_key: S3SecretAccessKey::new("SECRETEXAMPLE".into()),
                    session_token: None,
                }),
                identities: Some(test_identities()?),
            },
        );
        anyhow::Ok(())
    })?;
    Ok(secrets)
}

fn s3_store_block(
    name: &str,
    endpoint: &str,
    bucket: &str,
    prefix: &str,
    store_id: &str,
    recipient: &str,
) -> String {
    let commitment = "0123456789abcdef".repeat(4);
    format!(
        r#"
[files.stores.{name}]
type = "s3"
endpoint = "{endpoint}"
region = "us-west-004"
bucket = "{bucket}"
prefix = "{prefix}"
path_style = true

[files.stores.{name}.encryption]
mode = "encrypted"
store_id = "{store_id}"
recipient_policy = "pq-required"
active_gen = 1
min_next_gen = 2
generations = [
  {{ id = 1, commitment = "{commitment}" }},
]
recipients = [
  "{recipient}",
]
"#
    )
}

#[test]
fn legacy_blob_dir_synthesizes_local_store_and_rejects_conflicts() -> anyhow::Result<()> {
    let cfg = Config::from_toml_and_secrets(
        &base_toml(
            r#"
[files]
blob_dir = "/tmp/myctx-cfg-test-blobs"
"#,
        ),
        minimal_secrets(),
    )?;
    assert_eq!(cfg.files.default_store.as_str(), "local");
    assert_eq!(cfg.files.stores.len(), 1);
    let (local_name, local_cfg) = cfg
        .files
        .plaintext_store()
        .context("the unencrypted store must exist")?;
    assert_eq!(local_name.as_str(), "local");
    assert_eq!(
        local_cfg.blob_dir,
        PathBuf::from("/tmp/myctx-cfg-test-blobs")
    );
    assert!(cfg.files.s3_store_names().is_empty());

    // Reject mixing legacy top-level blob_dir with [files.stores]
    let conflicting = base_toml(
        r#"
[files]
blob_dir = "/tmp/old"
[files.stores.local]
type = "local"
blob_dir = "/tmp/new"
"#,
    );
    assert!(
        Config::from_toml_and_secrets(&conflicting, minimal_secrets())
            .err()
            .is_some_and(|e| e.to_string().contains("conflicting files configuration"))
    );

    // Reject more than one `type = "local"` store
    let two_locals = base_toml(
        r#"
[files]
default_store = "local"
[files.stores.local]
type = "local"
blob_dir = "/tmp/a"
[files.stores.local2]
type = "local"
blob_dir = "/tmp/b"
"#,
    );
    assert!(
        Config::from_toml_and_secrets(&two_locals, minimal_secrets())
            .err()
            .is_some_and(|e| e.to_string().contains("at most one plaintext local store"))
    );
    Ok(())
}

#[test]
fn multi_store_s3_config_parses_canonicalizes_and_computes_keys() -> anyhow::Result<()> {
    let pq1 = myctx_test_basics::test_pq_age_recipient(1)?;
    let pq2 = myctx_test_basics::test_pq_age_recipient(2)?;
    let id1 = StoreId::now_v7().to_string();
    let id2 = StoreId::now_v7().to_string();
    let toml = base_toml(&format!(
        r#"
[files]
default_store = "myb2"
max_blob_bytes = 5368709120
upload_cutoff_bytes = 8388608
multipart_chunks_per_part = 16
max_proxied_chunks_per_part = 64

[files.stores.local]
type = "local"
blob_dir = "/var/lib/myctx/blobs"
{}
{}
"#,
        s3_store_block(
            "myb2",
            "https://S3.US-West-004.BackblazeB2.com:443/",
            "myctx-blobs",
            "/prod/",
            &id1,
            &pq1,
        ),
        s3_store_block(
            "my_r2",
            "https://acct.r2.cloudflarestorage.com/",
            "myctx-blobs",
            "prod2",
            &id2,
            &pq2,
        ),
    ));

    let cfg = Config::from_toml_and_secrets(&toml, s3_test_secrets(&["myb2", "my_r2"])?)?;
    assert_eq!(cfg.files.default_store.as_str(), "myb2");
    assert_eq!(cfg.files.stores.len(), 3);
    let myb2_name = StoreName::try_new("myb2")?;
    let myb2 = cfg.files.s3_store(&myb2_name).context("myb2 store")?;
    assert_eq!(
        myb2.canonical_endpoint(),
        "https://s3.us-west-004.backblazeb2.com"
    );
    assert_eq!(myb2.prefix.as_str(), "prod");
    assert_eq!(myb2.provider_max_chunks_per_part(), 5114);
    assert_eq!(myb2.effective_upload_cutoff_bytes(&cfg.files), 8_388_608);
    assert_eq!(myb2.effective_chunks_per_part(&cfg.files), 16);

    // AWS 5 GiB part cap -> 5119 chunks/part
    let mut aws = myb2.clone();
    aws.provider_max_part_bytes = ProviderPartBytes::try_new(5 * 1024 * 1024 * 1024)?;
    assert_eq!(aws.provider_max_chunks_per_part(), 5119);
    aws.provider_max_part_bytes = ProviderPartBytes::try_new(u64::MAX)?;
    assert_eq!(aws.provider_max_chunks_per_part(), u32::MAX);
    Ok(())
}

#[test]
fn s3_encryption_rejects_mixed_recipients_legacy_writer_and_bad_generations() -> anyhow::Result<()>
{
    let pq = myctx_test_basics::test_pq_age_recipient(7)?;
    let classical = myctx_test_basics::test_classical_age_recipient(9)?;
    let sid = StoreId::now_v7().to_string();
    let commitment = "0123456789abcdef".repeat(4);

    let wrap = |files_body: &str| base_toml(files_body);

    // 1. Mixed classical + PQ recipients forbidden even under legacy-read-only
    let mixed = wrap(&format!(
        r#"
[files]
default_store = "local"
[files.stores.local]
type = "local"
blob_dir = "/tmp/local"
[files.stores.myb2]
type = "s3"
endpoint = "https://s3.example.com"
region = "us-east-1"
bucket = "my-bucket"
[files.stores.myb2.encryption]
mode = "encrypted"
store_id = "{sid}"
recipient_policy = "legacy-read-only"
active_gen = 1
min_next_gen = 2
generations = [{{ id = 1, commitment = "{commitment}" }}]
recipients = ["{pq}", "{classical}"]
"#
    ));
    assert!(
        Config::from_toml_and_secrets(&mixed, s3_test_secrets(&["myb2"])?)
            .err()
            .is_some_and(|e| e.to_string().contains("must not mix"))
    );

    // 2. Classical recipient forbidden under pq-required
    let classical_under_pq = wrap(&format!(
        r#"
[files]
default_store = "myb2"
[files.stores.myb2]
type = "s3"
endpoint = "https://s3.example.com"
region = "us-east-1"
bucket = "my-bucket"
[files.stores.myb2.encryption]
mode = "encrypted"
store_id = "{sid}"
recipient_policy = "pq-required"
active_gen = 1
min_next_gen = 2
generations = [{{ id = 1, commitment = "{commitment}" }}]
recipients = ["{classical}"]
"#
    ));
    assert!(
        Config::from_toml_and_secrets(&classical_under_pq, s3_test_secrets(&["myb2"])?)
            .err()
            .is_some_and(|e| e.to_string().contains("pq-required"))
    );

    // 3. legacy-read-only rejected as default_store, allowed as non-default read-only store
    let legacy_as_writer = wrap(&format!(
        r#"
[files]
default_store = "old_s3"
[files.stores.old_s3]
type = "s3"
endpoint = "https://s3.example.com"
region = "us-east-1"
bucket = "my-bucket"
[files.stores.old_s3.encryption]
mode = "encrypted"
store_id = "{sid}"
recipient_policy = "legacy-read-only"
active_gen = 1
min_next_gen = 2
generations = [{{ id = 1, commitment = "{commitment}" }}]
recipients = ["{classical}"]
"#
    ));
    assert!(
        Config::from_toml_and_secrets(&legacy_as_writer, s3_test_secrets(&["old_s3"])?)
            .err()
            .is_some_and(|e| e.to_string().contains("legacy-read-only"))
    );

    let legacy_as_reader = wrap(&format!(
        r#"
[files]
default_store = "local"
[files.stores.local]
type = "local"
blob_dir = "/tmp/local"
[files.stores.old_s3]
type = "s3"
endpoint = "https://s3.example.com"
region = "us-east-1"
bucket = "my-bucket"
[files.stores.old_s3.encryption]
mode = "encrypted"
store_id = "{sid}"
recipient_policy = "legacy-read-only"
active_gen = 1
min_next_gen = 2
generations = [{{ id = 1, commitment = "{commitment}" }}]
recipients = ["{classical}"]
"#
    ));
    assert!(
        Config::from_toml_and_secrets(&legacy_as_reader, s3_test_secrets(&["old_s3"])?).is_ok()
    );

    // 4. active_gen not in generations
    let missing_active = wrap(&format!(
        r#"
[files]
default_store = "myb2"
[files.stores.myb2]
type = "s3"
endpoint = "https://s3.example.com"
region = "us-east-1"
bucket = "my-bucket"
[files.stores.myb2.encryption]
mode = "encrypted"
store_id = "{sid}"
active_gen = 2
min_next_gen = 3
generations = [{{ id = 1, commitment = "{commitment}" }}]
recipients = ["{pq}"]
"#
    ));
    assert!(
        Config::from_toml_and_secrets(&missing_active, s3_test_secrets(&["myb2"])?)
            .err()
            .is_some_and(|e| e.to_string().contains("active_gen (2) is not present"))
    );

    // 5. min_next_gen <= max(generations.id)
    let bad_hwm = wrap(&format!(
        r#"
[files]
default_store = "myb2"
[files.stores.myb2]
type = "s3"
endpoint = "https://s3.example.com"
region = "us-east-1"
bucket = "my-bucket"
[files.stores.myb2.encryption]
mode = "encrypted"
store_id = "{sid}"
active_gen = 2
min_next_gen = 2
generations = [
  {{ id = 1, commitment = "{commitment}" }},
  {{ id = 2, commitment = "{commitment}" }},
]
recipients = ["{pq}"]
"#
    ));
    assert!(
        Config::from_toml_and_secrets(&bad_hwm, s3_test_secrets(&["myb2"])?)
            .err()
            .is_some_and(|e| e.to_string().contains("min_next_gen (2)"))
    );

    // 6. Insecure http:// endpoint rejected without allow_insecure_http = true
    let insecure = wrap(&format!(
        r#"
[files]
default_store = "myb2"
{}
"#,
        s3_store_block("myb2", "http://minio.local:9000", "bkt", "prod", &sid, &pq)
    ));
    assert!(
        Config::from_toml_and_secrets(&insecure, s3_test_secrets(&["myb2"])?)
            .err()
            .is_some_and(|e| e.to_string().contains("allow_insecure_http"))
    );

    // 7. Duplicate generation IDs rejected
    let dup_gen = wrap(&format!(
        r#"
[files]
default_store = "myb2"
[files.stores.myb2]
type = "s3"
endpoint = "https://s3.example.com"
region = "us-east-1"
bucket = "my-bucket"
[files.stores.myb2.encryption]
mode = "encrypted"
store_id = "{sid}"
active_gen = 1
min_next_gen = 2
generations = [
  {{ id = 1, commitment = "{commitment}" }},
  {{ id = 1, commitment = "{commitment}" }},
]
recipients = ["{pq}"]
"#
    ));
    assert!(
        Config::from_toml_and_secrets(&dup_gen, s3_test_secrets(&["myb2"])?)
            .err()
            .is_some_and(|e| e.to_string().contains("duplicate generation id"))
    );
    Ok(())
}

#[rstest]
#[case::same_prefix_canonical_endpoint(
    "https://S3.Example.com:443/",
    "bkt",
    "prod",
    "https://s3.example.com",
    "bkt",
    "/prod/",
    false
)]
#[case::empty_prefix_overlaps_non_empty(
    "https://s3.example.com",
    "bkt",
    "",
    "https://s3.example.com",
    "bkt",
    "prod",
    false
)]
#[case::segment_ancestor_overlaps(
    "https://s3.example.com",
    "bkt",
    "prod",
    "https://s3.example.com",
    "bkt",
    "prod/v2",
    false
)]
#[case::sibling_prefix_allowed(
    "https://s3.example.com",
    "bkt",
    "prod",
    "https://s3.example.com",
    "bkt",
    "prod2",
    true
)]
#[case::different_bucket_allowed(
    "https://s3.example.com",
    "bkt-a",
    "prod",
    "https://s3.example.com",
    "bkt-b",
    "prod",
    true
)]
fn physical_namespace_overlap_cases(
    #[case] ep_a: &str,
    #[case] bkt_a: &str,
    #[case] pfx_a: &str,
    #[case] ep_b: &str,
    #[case] bkt_b: &str,
    #[case] pfx_b: &str,
    #[case] allowed: bool,
) -> anyhow::Result<()> {
    let pq = myctx_test_basics::test_pq_age_recipient(11)?;
    let id_a = StoreId::now_v7().to_string();
    let id_b = StoreId::now_v7().to_string();
    let toml = base_toml(&format!(
        r#"
[files]
default_store = "store_a"
{}
{}
"#,
        s3_store_block("store_a", ep_a, bkt_a, pfx_a, &id_a, &pq),
        s3_store_block("store_b", ep_b, bkt_b, pfx_b, &id_b, &pq),
    ));
    let res = Config::from_toml_and_secrets(&toml, s3_test_secrets(&["store_a", "store_b"])?);
    assert_eq!(res.is_ok(), allowed, "unexpected result: {res:?}");
    Ok(())
}

#[test]
fn bootstrap_mode_loads_s3_store_before_keys_init_and_rejects_strict() -> anyhow::Result<()> {
    let pq = myctx_test_basics::test_pq_age_recipient(21)?;
    let pre_init_toml = base_toml(&format!(
        r#"
[files]
default_store = "myb2"

[files.stores.myb2]
type = "s3"
endpoint = "https://s3.us-west-004.backblazeb2.com"
region = "us-west-004"
bucket = "myctx-blobs"
prefix = "prod"

[files.stores.myb2.encryption]
mode = "encrypted"
recipient_policy = "pq-required"
recipients = ["{pq}"]
"#
    ));

    let store_name = StoreName::try_new("myb2")?;

    // Strict mode MUST fail before store_id / generations exist
    assert!(Config::from_toml_and_secrets(&pre_init_toml, s3_test_secrets(&["myb2"])?).is_err());

    // Bootstrap mode (`keys --store myb2 init`) succeeds without DB/OAuth/identities/store_id
    let dir = tempfile::tempdir()?;
    let s3_secret = secret_file(&dir, "s3_secret", "file-secret-wins\n")?;
    let env_map: HashMap<&str, &str> = HashMap::from([
        ("MYCTX_S3_ACCESS_KEY_ID", "AKIA-BOOT"),
        ("MYCTX_S3_SECRET_ACCESS_KEY_FILE", s3_secret.as_str()),
        ("MYCTX_S3_SECRET_ACCESS_KEY", "inline-should-lose"),
    ]);
    let boot = Config::from_toml_for_keys_init_with_env(&pre_init_toml, &store_name, |k| {
        env_map.get(k).map(|v| (*v).to_string())
    })?;
    assert_eq!(boot.store_name, store_name);
    assert!(boot.store.encryption.store_id.is_none());
    assert!(boot.store.encryption.generations.is_empty());
    assert_eq!(
        boot.credentials.access_key_id.as_ref().expose(),
        "AKIA-BOOT"
    );
    assert_eq!(
        boot.credentials.secret_access_key.as_ref().expose(),
        "file-secret-wins"
    );

    // Strict CLI loader rejects pre-init config
    assert!(
        Config::from_toml_for_cli_with_env(&pre_init_toml, &store_name, |k| env_map
            .get(k)
            .map(|v| (*v).to_string()),)
        .is_err()
    );
    Ok(())
}

#[test]
fn store_secret_precedence_scoping_and_debug_redaction() -> anyhow::Result<()> {
    let myb2 = StoreName::try_new("myb2")?;
    let my_r2 = StoreName::try_new("my_r2")?;

    let dir = tempfile::tempdir()?;
    let b2_ak = secret_file(&dir, "b2_ak", "b2-ak-from-file\n")?;
    let (b2_private, b2_public) = new_identity()?;
    let (shared_private, shared_public) = new_identity()?;
    let b2_id = secret_file(&dir, "b2_id", b2_private.as_ref().expose())?;
    let shared_id = secret_file(&dir, "shared_id", shared_private.as_ref().expose())?;
    let env_map: HashMap<&str, &str> = HashMap::from([
        // Per-store FILE beats per-store inline
        ("MYCTX_STORE_MYB2_ACCESS_KEY_ID_FILE", b2_ak.as_str()),
        ("MYCTX_STORE_MYB2_ACCESS_KEY_ID", "b2-ak-inline"),
        ("MYCTX_STORE_MYB2_SECRET_ACCESS_KEY", "b2-sk-inline"),
        ("MYCTX_STORE_MYB2_SESSION_TOKEN", "b2-sts-token"),
        ("MYCTX_STORE_MYB2_IDENTITIES_FILE", b2_id.as_str()),
        ("MYCTX_STORE_MYB2_IDENTITIES", "inline-id-loses"),
        // Unscoped S3 fallback (must NOT leak to my_r2 in multi-store mode)
        ("MYCTX_S3_ACCESS_KEY_ID", "unscoped-ak"),
        ("MYCTX_S3_SECRET_ACCESS_KEY", "unscoped-sk"),
        // Shared identities fallback (applies to my_r2 because per-store is unset)
        ("MYCTX_BLOBS_IDENTITIES_FILE", shared_id.as_str()),
    ]);
    let lookup = |k: &str| env_map.get(k).map(|v| (*v).to_string());

    // Multi-store mode
    let s3_both = [myb2.clone(), my_r2.clone()];
    let multi = resolve_all_store_secrets(&s3_both, &encrypted_stores(&[&myb2, &my_r2]), lookup)?;
    let b2_sec = multi.get(&myb2).context("myb2 secrets")?;
    let b2_s3 = b2_sec.s3.as_ref().context("myb2 s3 creds")?;
    assert_eq!(b2_s3.access_key_id.as_ref().expose(), "b2-ak-from-file");
    assert_eq!(b2_s3.secret_access_key.as_ref().expose(), "b2-sk-inline");
    assert_eq!(
        b2_s3
            .session_token
            .as_ref()
            .map(|token| token.as_ref().expose()),
        Some("b2-sts-token")
    );
    assert_eq!(public_keys(b2_sec.identities.as_ref())?, [b2_public]);

    let r2_sec = multi.get(&my_r2).context("my_r2 secrets")?;
    assert!(
        r2_sec.s3.is_none(),
        "unscoped MYCTX_S3_* must not leak in multi-S3 mode"
    );
    assert_eq!(public_keys(r2_sec.identities.as_ref())?, [shared_public]);

    // Single-store mode falls back to MYCTX_S3_* for my_r2
    let single = resolve_all_store_secrets(
        std::slice::from_ref(&my_r2),
        &encrypted_stores(&[&my_r2]),
        lookup,
    )?;
    let r2_single = single
        .get(&my_r2)
        .and_then(|s| s.s3.as_ref())
        .context("single-store fallback")?;
    assert_eq!(r2_single.access_key_id.as_ref().expose(), "unscoped-ak");
    assert_eq!(r2_single.secret_access_key.as_ref().expose(), "unscoped-sk");

    // Debug redaction check across RuntimeSecrets
    let mut rt = minimal_secrets();
    rt.store_secrets = multi;
    let dbg = format!("{rt:?}");
    [
        "b2-ak-from-file",
        "b2-sk-inline",
        "b2-sts-token",
        b2_private.as_ref().expose(),
        shared_private.as_ref().expose(),
    ]
    .into_iter()
    .for_each(|secret| {
        assert!(
            !dbg.contains(secret),
            "secret {secret:?} leaked in Debug: {dbg}"
        );
    });
    assert!(dbg.contains("myb2"));
    assert!(dbg.contains("[REDACTED]"));
    Ok(())
}

#[cfg(unix)]
#[test]
fn remote_only_verify_runtime_prereqs_skips_local_blob_dir() -> anyhow::Result<()> {
    let dir = tempfile::Builder::new()
        .prefix("lc-cfg-s3prereq-")
        .tempdir()?;
    let pq = myctx_test_basics::test_pq_age_recipient(33)?;
    let sid = StoreId::now_v7().to_string();
    let toml = base_toml(&format!(
        r#"
[files]
default_store = "myb2"
{}
"#,
        s3_store_block("myb2", "https://s3.example.com", "bkt", "prod", &sid, &pq)
    ));

    let store_name = StoreName::try_new("myb2")?;
    let mut secrets = minimal_secrets();
    secrets.store_secrets.insert(
        store_name,
        StoreSecrets {
            s3: Some(S3Credentials {
                access_key_id: S3AccessKeyId::new("AKIA-TEST".into()),
                secret_access_key: S3SecretAccessKey::new("SK-TEST".into()),
                session_token: None,
            }),
            identities: Some(test_identities()?),
        },
    );

    let mut cfg = Config::from_toml_and_secrets(&toml, secrets)?;
    // Point unused legacy blob_dir at an impossible path to prove remote-only skips local dir creation
    cfg.files.blob_dir = dir.path().join("never-created-local-blob-dir");
    assert!(cfg.files.plaintext_store().is_none());
    assert_eq!(cfg.files.local_stores().count(), 0);

    cfg.verify_runtime_prereqs()?;
    assert!(
        !cfg.files.blob_dir.exists(),
        "remote-only S3 deployment must not create local blob_dir"
    );

    Ok(())
}

#[test]
fn multipart_phase2_config_defaults_helpers_and_validation() -> anyhow::Result<()> {
    let base = |files_extra: &str| {
        base_toml(&format!(
            r#"
[files]
blob_dir = "/tmp/lc-blobs"
{files_extra}
"#
        ))
    };

    // Defaults and byte-limit helpers at K = 64
    let default_cfg = Config::from_toml_and_secrets(&base(""), minimal_secrets())?;
    assert_eq!(
        default_cfg.files.multipart_session_ttl.into_inner(),
        Duration::from_secs(86_400)
    );
    assert!(!default_cfg.files.multipart_strict_mime_allowlist);
    assert_eq!(
        default_cfg.files.max_proxied_chunks_per_part.into_inner(),
        64
    );

    // Explicit valid boundary overrides
    let custom_cfg = Config::from_toml_and_secrets(
        &base(
            "multipart_session_ttl = \"60s\"\nmultipart_strict_mime_allowlist = true\nmultipart_chunks_per_part = 5\nmax_proxied_chunks_per_part = 5119\n",
        ),
        minimal_secrets(),
    )?;
    assert_eq!(
        custom_cfg.files.multipart_session_ttl.into_inner(),
        Duration::from_secs(60)
    );
    assert!(custom_cfg.files.multipart_strict_mime_allowlist);
    assert_eq!(
        custom_cfg.files.max_proxied_chunks_per_part.into_inner(),
        5119
    );

    // Reject out-of-range TTL and chunk bounds
    [
        "multipart_session_ttl = \"59s\"\n",
        "multipart_session_ttl = \"7d 1s\"\n",
        "multipart_chunks_per_part = 5\nmax_proxied_chunks_per_part = 4\n",
        "max_proxied_chunks_per_part = 5120\n",
        "multipart_chunks_per_part = 32\nmax_proxied_chunks_per_part = 16\n",
    ]
    .into_iter()
    .for_each(|bad| {
        assert!(
            Config::from_toml_and_secrets(&base(bad), minimal_secrets()).is_err(),
            "expected config error for: {bad:?}"
        );
    });

    // Reject max_proxied_chunks_per_part exceeding S3 store provider_max_chunks_per_part (R2 = 5114)
    let pq = myctx_test_basics::test_pq_age_recipient(42)?;
    let sid = StoreId::now_v7().to_string();
    let over_r2 = base_toml(&format!(
        r#"
[files]
default_store = "my_r2"
max_proxied_chunks_per_part = 5115
{}
"#,
        s3_store_block(
            "my_r2",
            "https://acct.r2.cloudflarestorage.com",
            "bkt",
            "prod",
            &sid,
            &pq
        )
    ));
    assert!(
        Config::from_toml_and_secrets(&over_r2, s3_test_secrets(&["my_r2"])?)
            .err()
            .is_some_and(|e| e.to_string().contains("provider ceiling"))
    );

    Ok(())
}

fn local_enc_store_block(
    name: &str,
    blob_dir: &str,
    store_id: &str,
    recipient: &str,
    policy: &str,
) -> String {
    let commitment = "0123456789abcdef".repeat(4);
    format!(
        r#"
[files.stores.{name}]
type = "local"
blob_dir = "{blob_dir}"

[files.stores.{name}.encryption]
mode = "encrypted"
store_id = "{store_id}"
recipient_policy = "{policy}"
active_gen = 1
min_next_gen = 2
generations = [
  {{ id = 1, commitment = "{commitment}" }},
]
recipients = [
  "{recipient}",
]
"#
    )
}

fn local_enc_test_secrets(stores: &[&str]) -> anyhow::Result<RuntimeSecrets> {
    let mut secrets = minimal_secrets();
    stores.iter().try_for_each(|name| {
        let store_name = StoreName::try_new(*name)?;
        secrets.store_secrets.insert(
            store_name,
            StoreSecrets {
                s3: None,
                identities: Some(test_identities()?),
            },
        );
        anyhow::Ok(())
    })?;
    Ok(secrets)
}

#[test]
fn local_encrypted_store_parses_capabilities_and_multiplicity() -> anyhow::Result<()> {
    let pq1 = myctx_test_basics::test_pq_age_recipient(51)?;
    let pq2 = myctx_test_basics::test_pq_age_recipient(52)?;
    let classical = myctx_test_basics::test_classical_age_recipient(53)?;
    let id1 = StoreId::now_v7().to_string();
    let id2 = StoreId::now_v7().to_string();
    let id3 = StoreId::now_v7().to_string();
    let id4 = StoreId::now_v7().to_string();

    // 1. Fresh deployment naming its single LocalEncrypted store "local" with omitted default_store
    let fresh_local_enc = format!(
        r#"
[server]
public_base_url = "https://ctx.example.com"
[auth.provider]
id = "rauthy"
issuer = "https://id.example.com"
client_id = "lc"
{}
"#,
        local_enc_store_block(
            "local",
            "/var/lib/myctx/blobs-enc",
            &id1,
            &pq1,
            "pq-required"
        )
    );
    let fresh_cfg =
        Config::from_toml_and_secrets(&fresh_local_enc, local_enc_test_secrets(&["local"])?)?;
    assert_eq!(fresh_cfg.files.default_store.as_str(), "local");
    assert!(fresh_cfg.files.plaintext_store().is_none());
    let local_name = StoreName::try_new("local")?;
    let default_store_cfg = fresh_cfg
        .files
        .default_store_config()
        .context("default store")?;
    assert!(matches!(default_store_cfg, StoreConfig::LocalEncrypted(_)));
    assert!(default_store_cfg.encryption().is_some());
    assert_eq!(
        default_store_cfg.local_root(),
        Some(Path::new("/var/lib/myctx/blobs-enc"))
    );
    assert!(!default_store_cfg.is_plaintext());
    assert!(default_store_cfg.encryption().is_some());
    assert!(default_store_cfg.is_writable());
    assert!(!default_store_cfg.supports_resumable_uploads());
    assert!(fresh_cfg.files.local_encrypted_store(&local_name).is_some());
    assert!(fresh_cfg.files.s3_store(&local_name).is_none());
    assert!(fresh_cfg.files.s3_store_names().is_empty());
    assert_eq!(
        fresh_cfg.files.encrypted_stores(),
        encrypted_stores(&[&local_name])
    );

    // 2. Mixed deployment: 1 LocalPlaintext + 2 LocalEncrypted (1 writable + 1 legacy-read-only) + 1 S3Encrypted
    let mixed_toml = format!(
        r#"
[server]
public_base_url = "https://ctx.example.com"
[auth.provider]
id = "rauthy"
issuer = "https://id.example.com"
client_id = "lc"

[files]
default_store = "enc_a"

[files.stores.local]
type = "local"
blob_dir = "/tmp/lc-mixed-cas"
{}
{}
{}
"#,
        local_enc_store_block("enc_a", "/tmp/lc-mixed-enc-a", &id1, &pq1, "pq-required"),
        local_enc_store_block(
            "enc_ro",
            "/tmp/lc-mixed-enc-ro",
            &id2,
            &classical,
            "legacy-read-only"
        ),
        s3_store_block("myb2", "https://s3.example.com", "bkt", "prod", &id3, &pq2),
    );
    let mut secrets = s3_test_secrets(&["myb2"])?;
    ["enc_a", "enc_ro"].into_iter().try_for_each(|name| {
        secrets.store_secrets.insert(
            StoreName::try_new(name)?,
            StoreSecrets {
                s3: None,
                identities: Some(test_identities()?),
            },
        );
        anyhow::Ok(())
    })?;
    let cfg = Config::from_toml_and_secrets(&mixed_toml, secrets)?;
    assert_eq!(cfg.files.stores.len(), 4);

    let local_plaintext = cfg
        .files
        .store(&StoreName::try_new("local")?)
        .context("local")?;
    assert!(local_plaintext.is_plaintext());
    assert!(!local_plaintext.encryption().is_some());
    assert!(local_plaintext.is_writable());
    assert!(!local_plaintext.supports_resumable_uploads());
    assert_eq!(
        local_plaintext.local_root(),
        Some(Path::new("/tmp/lc-mixed-cas"))
    );
    assert!(local_plaintext.encryption().is_none());

    let enc_ro = cfg
        .files
        .store(&StoreName::try_new("enc_ro")?)
        .context("enc_ro")?;
    assert!(!enc_ro.is_plaintext());
    assert!(enc_ro.encryption().is_some());
    assert!(!enc_ro.is_writable());
    assert!(!enc_ro.supports_resumable_uploads());

    let s3 = cfg
        .files
        .store(&StoreName::try_new("myb2")?)
        .context("myb2")?;
    assert!(!s3.is_plaintext());
    assert!(s3.encryption().is_some());
    assert!(s3.is_writable());
    assert!(s3.supports_resumable_uploads());
    assert!(s3.local_root().is_none());

    let local_list: Vec<(&str, &Path, bool)> = cfg
        .files
        .local_stores()
        .map(|(n, p, enc)| (n.as_str(), p, enc))
        .collect();
    assert_eq!(
        local_list,
        vec![
            ("enc_a", Path::new("/tmp/lc-mixed-enc-a"), true),
            ("enc_ro", Path::new("/tmp/lc-mixed-enc-ro"), true),
            ("local", Path::new("/tmp/lc-mixed-cas"), false),
        ]
    );
    let encrypted = cfg.files.encrypted_stores();
    let encrypted: Vec<_> = encrypted
        .iter()
        .map(|(name, keys)| (name.as_str(), *keys))
        .collect();
    assert_eq!(
        encrypted,
        [
            ("enc_a", ClassicalKeys::Refused),
            ("enc_ro", ClassicalKeys::Allowed),
            ("myb2", ClassicalKeys::Refused),
        ]
    );
    assert_eq!(cfg.files.s3_store_names().len(), 1);
    assert_eq!(cfg.files.local_encrypted_store_names().len(), 2);

    // 3. Reject legacy-read-only LocalEncrypted as default_store
    let ro_default = format!(
        r#"
[server]
public_base_url = "https://ctx.example.com"
[auth.provider]
id = "rauthy"
issuer = "https://id.example.com"
client_id = "lc"
[files]
default_store = "enc_ro"
{}
"#,
        local_enc_store_block(
            "enc_ro",
            "/tmp/lc-ro-default",
            &id4,
            &classical,
            "legacy-read-only"
        )
    );
    assert!(
        Config::from_toml_and_secrets(&ro_default, local_enc_test_secrets(&["enc_ro"])?)
            .err()
            .is_some_and(|e| e.to_string().contains("legacy-read-only"))
    );

    Ok(())
}

fn wrap_files_toml(files_body: &str) -> String {
    format!(
        "[server]\npublic_base_url = \"https://ctx.example.com\"\n\
         [auth.provider]\nid = \"rauthy\"\nissuer = \"https://id.example.com\"\nclient_id = \"lc\"\n{files_body}\n"
    )
}

fn local_enc_toml(
    store_name: &str,
    blob_dir: &str,
    sid: &str,
    recipient: &str,
    policy: &str,
) -> String {
    wrap_files_toml(&format!(
        "[files]\ndefault_store = \"{store_name}\"\n{}",
        local_enc_store_block(store_name, blob_dir, sid, recipient, policy)
    ))
}

#[test]
fn local_encrypted_rejects_mode_none_relative_path_and_max_blob_overflow() -> anyhow::Result<()> {
    let pq = myctx_test_basics::test_pq_age_recipient(61)?;
    let sid = StoreId::now_v7().to_string();
    let commitment = "0123456789abcdef".repeat(4);

    let cases: [(&str, String, RuntimeSecrets, Option<&str>); 6] = [
        (
            "encryption.mode = none",
            wrap_files_toml(&format!(
                "[files]\ndefault_store = \"local_enc\"\n\
                 [files.stores.local_enc]\ntype = \"local\"\nblob_dir = \"/tmp/lc-mode-none\"\n\
                 [files.stores.local_enc.encryption]\nmode = \"none\"\nrecipients = [\"{pq}\"]"
            )),
            local_enc_test_secrets(&["local_enc"])?,
            None,
        ),
        (
            "missing encryption.mode",
            wrap_files_toml(&format!(
                "[files]\ndefault_store = \"local_enc\"\n\
                 [files.stores.local_enc]\ntype = \"local\"\nblob_dir = \"/tmp/lc-no-mode\"\n\
                 [files.stores.local_enc.encryption]\nstore_id = \"{sid}\"\nactive_gen = 1\n\
                 min_next_gen = 2\ngenerations = [{{ id = 1, commitment = \"{commitment}\" }}]\n\
                 recipients = [\"{pq}\"]"
            )),
            local_enc_test_secrets(&["local_enc"])?,
            None,
        ),
        (
            "relative blob_dir",
            local_enc_toml("local_enc", "relative/blobs-enc", &sid, &pq, "pq-required"),
            local_enc_test_secrets(&["local_enc"])?,
            Some("absolute path"),
        ),
        (
            "missing blob_dir",
            wrap_files_toml(&format!(
                "[files]\ndefault_store = \"local_enc\"\n\
                 [files.stores.local_enc]\ntype = \"local\"\n\
                 [files.stores.local_enc.encryption]\nmode = \"encrypted\"\nstore_id = \"{sid}\"\n\
                 active_gen = 1\nmin_next_gen = 2\n\
                 generations = [{{ id = 1, commitment = \"{commitment}\" }}]\n\
                 recipients = [\"{pq}\"]"
            )),
            local_enc_test_secrets(&["local_enc"])?,
            Some("blob_dir is required"),
        ),
        (
            "max_blob_bytes LCB2 overflow",
            wrap_files_toml(&format!(
                "[files]\ndefault_store = \"local_enc\"\nmax_blob_bytes = 9223372036854775807\n{}",
                local_enc_store_block("local_enc", "/tmp/lc-overflow", &sid, &pq, "pq-required")
            )),
            local_enc_test_secrets(&["local_enc"])?,
            Some("LCB2 maximum"),
        ),
        (
            "missing age identities in strict mode",
            local_enc_toml("local_enc", "/tmp/lc-missing-id", &sid, &pq, "pq-required"),
            minimal_secrets(),
            Some("missing age private identities"),
        ),
    ];

    cases
        .into_iter()
        .try_for_each(|(label, toml, secrets, expected_substr)| {
            let err = Config::from_toml_and_secrets(&toml, secrets)
                .err()
                .with_context(|| format!("expected rejection for {label}"))?;
            if let Some(substr) = expected_substr {
                assert!(
                    err.to_string().contains(substr),
                    "case {label}: expected {substr:?} in {err}"
                );
            }
            anyhow::Ok(())
        })?;

    Ok(())
}

#[test]
fn stage1_namespace_overlap_and_global_store_id_uniqueness() -> anyhow::Result<()> {
    let pq = myctx_test_basics::test_pq_age_recipient(71)?;
    let id_a = StoreId::now_v7().to_string();
    let id_b = StoreId::now_v7().to_string();

    let two_local_toml = |dir_a: &str, id1: &str, dir_b: &str, id2: &str| {
        wrap_files_toml(&format!(
            "[files]\ndefault_store = \"enc_a\"\n{}\n{}",
            local_enc_store_block("enc_a", dir_a, id1, &pq, "pq-required"),
            local_enc_store_block("enc_b", dir_b, id2, &pq, "pq-required"),
        ))
    };

    // 1. Duplicate store_id across LocalEncrypted + S3Encrypted rejected
    let dup_cross = wrap_files_toml(&format!(
        "[files]\ndefault_store = \"local_enc\"\n{}\n{}",
        local_enc_store_block("local_enc", "/tmp/lc-dup-local", &id_a, &pq, "pq-required"),
        s3_store_block("myb2", "https://s3.example.com", "bkt", "prod", &id_a, &pq),
    ));
    let mut secrets = s3_test_secrets(&["myb2"])?;
    secrets.store_secrets.insert(
        StoreName::try_new("local_enc")?,
        StoreSecrets {
            s3: None,
            identities: Some(test_identities()?),
        },
    );
    assert!(
        Config::from_toml_and_secrets(&dup_cross, secrets)
            .err()
            .is_some_and(|e| e.to_string().contains("duplicate encryption.store_id"))
    );

    // 2. Duplicate store_id across two LocalEncrypted stores rejected
    let dup_local = two_local_toml("/tmp/lc-dup-a", &id_a, "/tmp/lc-dup-b", &id_a);
    assert!(
        Config::from_toml_and_secrets(&dup_local, local_enc_test_secrets(&["enc_a", "enc_b"])?)
            .err()
            .is_some_and(|e| e.to_string().contains("duplicate encryption.store_id"))
    );

    // 3. Lexical normalization: equal, trailing slash, .., and nested paths rejected; sibling allowed
    [
        ("/tmp/lc-ov-same", "/tmp/lc-ov-same/", false),
        ("/tmp/lc-ov-dot/./x/../y", "/tmp/lc-ov-dot/y", false),
        ("/tmp/lc-ov-parent", "/tmp/lc-ov-parent/child", false),
        ("/tmp/lc-ov-parent/child", "/tmp/lc-ov-parent", false),
        ("/tmp/lc-ov-sib", "/tmp/lc-ov-sib2", true),
    ]
    .into_iter()
    .try_for_each(|(dir_a, dir_b, allowed)| {
        let toml = two_local_toml(dir_a, &id_a, dir_b, &id_b);
        let res =
            Config::from_toml_and_secrets(&toml, local_enc_test_secrets(&["enc_a", "enc_b"])?);
        assert_eq!(
            res.is_ok(),
            allowed,
            "unexpected overlap result for ({dir_a}, {dir_b}): {res:?}"
        );
        anyhow::Ok(())
    })?;

    // 4. LocalPlaintext + LocalEncrypted overlap rejected (equal & nested)
    let cas_overlap = wrap_files_toml(&format!(
        "[files]\ndefault_store = \"local_enc\"\n\
         [files.stores.local]\ntype = \"local\"\nblob_dir = \"/tmp/lc-cas-root\"\n{}",
        local_enc_store_block(
            "local_enc",
            "/tmp/lc-cas-root/encrypted",
            &id_a,
            &pq,
            "pq-required"
        ),
    ));
    assert!(
        Config::from_toml_and_secrets(&cas_overlap, local_enc_test_secrets(&["local_enc"])?)
            .err()
            .is_some_and(|e| e.to_string().contains("equal or nested blob_dir"))
    );

    // 5. Deepest-existing-ancestor canonicalization through a symlinked parent detects overlap
    //    even when the leaf store directories do NOT exist yet (pre-`keys init`).
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let base = tempfile::Builder::new()
            .prefix("lc-stage1-sym-")
            .tempdir()?;
        let real_parent = base.path().join("real");
        let link_parent = base.path().join("link");
        fs::create_dir_all(&real_parent)?;
        symlink(&real_parent, &link_parent)?;

        let path_a = real_parent.join("not-created-yet");
        let path_b = link_parent.join("not-created-yet").join("nested");
        let toml = two_local_toml(
            &path_a.display().to_string(),
            &id_a,
            &path_b.display().to_string(),
            &id_b,
        );
        let res =
            Config::from_toml_and_secrets(&toml, local_enc_test_secrets(&["enc_a", "enc_b"])?);
        assert!(
            res.err()
                .is_some_and(|e| e.to_string().contains("equal or nested blob_dir")),
            "symlinked ancestor overlap must be caught pre-init"
        );
    }

    // 6. Case sensitivity helper check
    assert!(local_paths_overlap_with_case(
        Path::new("/Var/Lib/Blobs"),
        Path::new("/var/lib/blobs/sub"),
        true
    ));
    assert!(!local_paths_overlap_with_case(
        Path::new("/Var/Lib/Blobs"),
        Path::new("/var/lib/blobs/sub"),
        false
    ));

    Ok(())
}

#[test]
fn secret_resolution_single_s3_fallback_preserved_with_local_encrypted_and_cli_loaders()
-> anyhow::Result<()> {
    let local_enc = StoreName::try_new("local_enc")?;
    let myb2 = StoreName::try_new("myb2")?;
    let pq = myctx_test_basics::test_pq_age_recipient(81)?;
    let id_local = StoreId::now_v7().to_string();
    let id_s3 = StoreId::now_v7().to_string();

    let dir = tempfile::tempdir()?;
    let (local_private, local_public) = new_identity()?;
    let (shared_private, shared_public) = new_identity()?;
    let local_id = secret_file(&dir, "local_id", local_private.as_ref().expose())?;
    let shared_id = secret_file(&dir, "shared_id", shared_private.as_ref().expose())?;
    let missing_id = dir.path().join("missing_id");
    let missing_id = missing_id.to_str().context("path")?;
    let env_map: HashMap<&str, &str> = HashMap::from([
        // Single-S3 fallback MUST still apply to myb2 even when local_enc is also encrypted!
        ("MYCTX_S3_ACCESS_KEY_ID", "AKIA-SINGLE-S3"),
        ("MYCTX_S3_SECRET_ACCESS_KEY", "SK-SINGLE-S3"),
        // Per-store identity for local_enc overrides shared MYCTX_BLOBS_IDENTITIES
        ("MYCTX_STORE_LOCAL_ENC_IDENTITIES_FILE", local_id.as_str()),
        ("MYCTX_BLOBS_IDENTITIES_FILE", shared_id.as_str()),
    ]);
    let lookup = |k: &str| env_map.get(k).map(|v| (*v).to_string());

    let resolved = resolve_all_store_secrets(
        std::slice::from_ref(&myb2),
        &encrypted_stores(&[&local_enc, &myb2]),
        lookup,
    )?;
    let local_sec = resolved.get(&local_enc).context("local_enc secrets")?;
    assert!(
        local_sec.s3.is_none(),
        "LocalEncrypted must never receive S3 credentials"
    );
    assert_eq!(
        public_keys(local_sec.identities.as_ref())?,
        std::slice::from_ref(&local_public)
    );

    let s3_sec = resolved.get(&myb2).context("myb2 secrets")?;
    let s3_creds = s3_sec
        .s3
        .as_ref()
        .context("single-S3 fallback must still work with LocalEncrypted present")?;
    assert_eq!(s3_creds.access_key_id.as_ref().expose(), "AKIA-SINGLE-S3");
    assert_eq!(
        public_keys(s3_sec.identities.as_ref())?,
        std::slice::from_ref(&shared_public)
    );

    // Full TOML with 1 LocalEncrypted + 1 S3Encrypted
    let strict_toml = wrap_files_toml(&format!(
        "[files]\ndefault_store = \"local_enc\"\n{}\n{}",
        local_enc_store_block(
            "local_enc",
            "/tmp/lc-cli-enc",
            &id_local,
            &pq,
            "pq-required"
        ),
        s3_store_block("myb2", "https://s3.example.com", "bkt", "prod", &id_s3, &pq),
    ));

    // Every read of a file with identities fails.
    let missing = |k: &str| match k {
        "MYCTX_STORE_LOCAL_ENC_IDENTITIES_FILE" | "MYCTX_BLOBS_IDENTITIES_FILE" => {
            Some(missing_id.to_owned())
        }
        _ => lookup(k),
    };

    // blobs CLI with require_identities=false (gc-blobs) succeeds without reading any identity files
    let gc_cfg = Config::from_toml_for_blobs_cli_with_env(
        &strict_toml,
        "postgres://context@localhost/context".into(),
        false,
        None,
        missing,
    )?;
    assert!(gc_cfg.secrets.store_identities(&local_enc).is_none());
    assert!(gc_cfg.secrets.store_identities(&myb2).is_none());
    assert!(gc_cfg.secrets.s3_credentials(&myb2).is_some());

    // blobs CLI with require_identities=true loads identities for BOTH local_enc and myb2
    let verify_cfg = Config::from_toml_for_blobs_cli_with_env(
        &strict_toml,
        "postgres://context@localhost/context".into(),
        true,
        None,
        lookup,
    )?;
    assert_eq!(
        public_keys(verify_cfg.secrets.store_identities(&local_enc))?,
        std::slice::from_ref(&local_public)
    );
    assert_eq!(
        public_keys(verify_cfg.secrets.store_identities(&myb2))?,
        std::slice::from_ref(&shared_public)
    );

    // Unified strict CLI loader for LocalEncrypted (no S3 creds needed)
    let local_cli =
        Config::from_toml_for_encrypted_cli_with_env(&strict_toml, &local_enc, true, lookup)?;
    assert!(matches!(
        local_cli.target,
        EncryptedStoreCliTarget::Local(_)
    ));
    assert_eq!(
        public_keys(local_cli.identities.as_ref())?,
        std::slice::from_ref(&local_public)
    );

    // Unified strict CLI loader with load_identities=false never touches identity files
    let local_cli_no_id =
        Config::from_toml_for_encrypted_cli_with_env(&strict_toml, &local_enc, false, missing)?;
    assert!(local_cli_no_id.identities.is_none());
    assert!(
        Config::from_toml_for_encrypted_cli_with_env(&strict_toml, &local_enc, true, missing,)
            .is_err(),
        "a missing identity file must fail when a command needs the identities"
    );

    // Only the shared identity file is set, and it is missing
    let lookups = std::cell::Cell::new(0);
    let shared_only = |k: &str| {
        (k == "MYCTX_BLOBS_IDENTITIES_FILE").then(|| {
            lookups.set(lookups.get() + 1);
            missing_id.to_owned()
        })
    };
    let load_shared_only = |load_identities| {
        Config::from_toml_for_encrypted_cli_with_env(
            &strict_toml,
            &local_enc,
            load_identities,
            shared_only,
        )
    };
    assert!(load_shared_only(false)?.identities.is_none());
    assert_eq!(
        lookups.get(),
        0,
        "no command looks for keys that it does not need"
    );
    let err = load_shared_only(true)
        .err()
        .context("a missing shared identity file must fail")?;
    assert!(format!("{err:#}").contains(missing_id), "{err:#}");
    assert_eq!(lookups.get(), 1);

    // Unified strict CLI loader for S3Encrypted (single-S3 fallback still works!)
    let s3_cli = Config::from_toml_for_encrypted_cli_with_env(&strict_toml, &myb2, true, lookup)?;
    assert!(matches!(s3_cli.target, EncryptedStoreCliTarget::S3 { .. }));

    // Pre-init LocalEncrypted bootstrap loader for `keys init` and `keys inspect` and `local-qualify`
    let pre_init_toml = format!(
        "[files]\ndefault_store = \"local_enc\"\n\
         [files.stores.local_enc]\ntype = \"local\"\nblob_dir = \"/tmp/lc-pre-init-enc\"\n\
         [files.stores.local_enc.encryption]\nmode = \"encrypted\"\n\
         recipient_policy = \"pq-required\"\nrecipients = [\"{pq}\"]\n"
    );
    let init_bundle =
        Config::from_toml_for_encrypted_keys_init_with_env(&pre_init_toml, &local_enc, |_| None)?;
    assert!(matches!(
        init_bundle.target,
        EncryptedStoreCliTarget::Local(_)
    ));
    assert!(init_bundle.target.encryption().store_id.is_none());

    let inspect_bundle =
        Config::from_toml_for_encrypted_inspect_with_env(&pre_init_toml, &local_enc, |_| None)?;
    assert!(matches!(
        inspect_bundle.target,
        EncryptedStoreCliTarget::Local(_)
    ));

    let qual = Config::from_toml_for_local_qualify(&pre_init_toml, &local_enc)?;
    assert!(qual.is_encrypted);
    assert_eq!(qual.blob_dir, PathBuf::from("/tmp/lc-pre-init-enc"));

    // local-qualify rejects S3 store
    assert!(Config::from_toml_for_local_qualify(&strict_toml, &myb2).is_err());

    // files-only strict loader works without any secrets
    let files_only = Config::from_toml_files_only(&strict_toml)?;
    assert_eq!(files_only.encrypted_stores().len(), 2);

    Ok(())
}

#[test]
fn external_as_default_scopes_validation() -> Result<()> {
    // Stock OIDC IdP mode: OIDC-only scopes_supported/required_scopes + canonical default_scopes.
    let valid_toml = r#"
[server]
public_base_url = "https://ctx.example.com"

[auth.provider]
id = "rauthy"
issuer = "https://id.example.com/auth/v1"
client_id = "myctx-console"
registration = "group"
allowed_groups = ["family"]

[auth.external_as]
provider = "rauthy"
scopes_supported = ["openid", "email", "groups", "sources:read", "sources:write"]
required_scopes = ["openid", "email", "groups", "sources:read"]
default_scopes = [
  "context:read",
  "context:write",
  "vault:read",
  "vault:write",
  "sharing:write",
  "sources:read",
  "sources:write",
]
"#;
    let cfg = Config::from_toml_and_secrets(valid_toml, minimal_secrets())?;
    assert_eq!(
        cfg.auth.external_as.scopes_supported,
        vec!["openid", "email", "groups", "sources:read", "sources:write"]
    );
    assert_eq!(
        cfg.auth.external_as.required_scopes,
        vec!["openid", "email", "groups", "sources:read"]
    );
    assert!(
        cfg.auth
            .external_as
            .default_scopes
            .has(AuthScope::ContextRead)
    );
    assert!(
        cfg.auth
            .external_as
            .default_scopes
            .has(AuthScope::VaultWrite)
    );
    // The old scopes for connected accounts are only names.
    assert_eq!(cfg.auth.external_as.default_scopes.to_strings().len(), 5);
    assert!(!cfg.auth.external_as.default_scopes.is_console_full());

    // Reject console:full, OIDC protocol scopes, unknown scopes, and write-without-read.
    [
        r#"default_scopes = ["console:full"]"#,
        r#"default_scopes = ["openid"]"#,
        r#"default_scopes = ["unknown:scope"]"#,
        r#"default_scopes = ["context:write"]"#,
        r#"default_scopes = ["vault:write"]"#,
        r#"default_scopes = ["sharing:write"]"#,
    ]
    .into_iter()
    .for_each(|bad| {
        let toml = format!(
            r#"
[server]
public_base_url = "https://ctx.example.com"

[auth.provider]
id = "rauthy"
issuer = "https://id.example.com/auth/v1"
client_id = "myctx-console"

[auth.external_as]
provider = "rauthy"
scopes_supported = ["openid", "email", "groups"]
required_scopes = ["openid"]
{bad}
"#
        );
        assert!(
            Config::from_toml_and_secrets(&toml, minimal_secrets()).is_err(),
            "expected config error for {bad}"
        );
    });

    Ok(())
}

#[test]
fn download_links_last_at_most_an_hour() {
    let resolve = |snippet: &str| {
        let raw = toml::from_str::<RawFilesConfig>(snippet)?;
        resolve_raw_files(raw, FilesValidationMode::Strict)
    };
    assert!(resolve("download_ttl = \"1h\"").is_ok());
    assert!(resolve("download_ttl = \"PT3600S\"").is_ok());
    assert!(resolve("download_ttl = \"1h 1s\"").is_err());
    assert!(resolve("download_ttl = \"0s\"").is_err());
    assert!(resolve("download_ttl = \"500ms\"").is_err());
    assert!(resolve("download_ttl_secs = 3600").is_err());
}

#[test]
fn duration_strings_parse_friendly_and_iso8601_and_reject_invalid() -> Result<()> {
    assert_eq!(parse_config_duration("500ms")?, Duration::from_millis(500));
    assert_eq!(parse_config_duration("30s")?, Duration::from_secs(30));
    assert_eq!(parse_config_duration("5m")?, Duration::from_secs(300));
    assert_eq!(parse_config_duration("1h 30m")?, Duration::from_secs(5_400));
    assert_eq!(parse_config_duration("24h")?, Duration::from_secs(86_400));
    assert_eq!(parse_config_duration("7d")?, Duration::from_secs(604_800));
    assert_eq!(parse_config_duration("1w")?, Duration::from_secs(604_800));
    assert_eq!(
        parse_config_duration("30d")?,
        Duration::from_secs(2_592_000)
    );
    assert_eq!(parse_config_duration("PT5M")?, Duration::from_secs(300));
    assert_eq!(parse_config_duration("P7D")?, Duration::from_secs(604_800));

    [
        "",
        "   ",
        "-5s",
        "-1d",
        "1mo",
        "1y",
        "P1M",
        "P1Y",
        "notaduration",
    ]
    .into_iter()
    .for_each(|bad| {
        assert!(
            parse_config_duration(bad).is_err(),
            "expected error for duration {bad:?}"
        );
    });

    let toml = r#"
[server]
public_base_url = "https://ctx.example.com"
db_statement_timeout = "1500ms"
db_file_statement_timeout = "45s"
mcp_request_timeout = "PT45S"
file_request_timeout = "3m"
trash_days = 7

[auth.provider]
issuer = "https://auth.example.com/auth/v1"
client_id = "myctx-console"

[auth.sessions]
idle_ttl = "7d"
absolute_ttl = "30d"
eligibility_recheck_ttl = "1d"
fresh_auth_ttl = "10m"

[files]
blob_dir = "/tmp/lc-blobs"
download_ttl = "20m"
upload_ttl = "15m"
multipart_session_ttl = "2d"

[connectors]
default_poll_interval = "10m"

[worker]
poll_interval = "5s"
"#;
    let cfg = Config::from_toml_and_secrets(toml, minimal_secrets())?;
    assert_eq!(
        cfg.server.db_statement_timeout.into_inner(),
        Duration::from_millis(1500)
    );
    assert_eq!(
        cfg.server.db_file_statement_timeout.into_inner(),
        Duration::from_secs(45)
    );
    assert_eq!(cfg.server.mcp_request_timeout, Duration::from_secs(45));
    assert_eq!(cfg.server.file_request_timeout, Duration::from_secs(180));
    assert_eq!(cfg.server.trash_days, 7);
    assert_eq!(
        cfg.auth.sessions.idle_ttl.into_inner(),
        Duration::from_secs(604_800)
    );
    assert_eq!(
        cfg.auth.sessions.absolute_ttl.into_inner(),
        Duration::from_secs(2_592_000)
    );
    assert_eq!(
        cfg.auth.sessions.eligibility_recheck_ttl.into_inner(),
        Duration::from_secs(86_400)
    );
    assert_eq!(
        cfg.auth.sessions.fresh_auth_ttl.into_inner(),
        Duration::from_secs(600)
    );
    assert_eq!(
        cfg.files.download_ttl.into_inner(),
        Duration::from_secs(1_200)
    );
    assert_eq!(cfg.files.upload_ttl, Duration::from_secs(900));
    assert_eq!(
        cfg.files.multipart_session_ttl.into_inner(),
        Duration::from_secs(172_800)
    );
    assert_eq!(
        cfg.connectors.default_poll_interval.into_inner(),
        Duration::from_secs(600)
    );
    assert_eq!(
        cfg.worker.poll_interval.into_inner(),
        Duration::from_secs(5)
    );

    // Removed legacy numeric keys must fail closed under deny_unknown_fields.
    [
        "[server]\npublic_base_url = \"https://ctx.example.com\"\ndb_statement_timeout_ms = 10000\n[auth.provider]\nissuer = \"https://auth.example.com/auth/v1\"\nclient_id = \"myctx-console\"\n",
        "[server]\npublic_base_url = \"https://ctx.example.com\"\n[auth.provider]\nissuer = \"https://auth.example.com/auth/v1\"\nclient_id = \"myctx-console\"\n[auth.sessions]\nidle_ttl_secs = 604800\n",
        "[server]\npublic_base_url = \"https://ctx.example.com\"\n[auth.provider]\nissuer = \"https://auth.example.com/auth/v1\"\nclient_id = \"myctx-console\"\n[files]\ndownload_ttl_secs = 900\n",
        "[server]\npublic_base_url = \"https://ctx.example.com\"\n[auth.provider]\nissuer = \"https://auth.example.com/auth/v1\"\nclient_id = \"myctx-console\"\n[connectors]\npoll_tick_secs = 30\n",
    ]
    .into_iter()
    .for_each(|legacy| {
        assert!(
            Config::from_toml_and_secrets(legacy, minimal_secrets()).is_err(),
            "expected legacy key rejection for:\n{legacy}"
        );
    });

    Ok(())
}

#[test]
fn typed_url_config_fields_preserve_canonical_origin_and_host() -> Result<()> {
    let toml = r#"
[server]
public_base_url = "https://Ctx.Example.com:8443///"

[auth.provider]
id = "rauthy"
issuer = "https://id.example.com/auth/v1"
internal_url = "http://127.0.0.1:8080/"
client_id = "myctx-console"

[auth.external_as]
provider = "rauthy"
introspect = true
introspection_url = "http://127.0.0.1:8080/oauth/introspect"
introspection_client_id = "myctx-rs"
introspection_client_secret_env = "MYCTX_INTROSPECTION_CLIENT_SECRET"
scopes_supported = ["openid", "email", "groups"]
required_scopes = ["openid"]
"#;
    let mut secrets = minimal_secrets();
    secrets.introspection_client_secret = Some("introspect-sec".into());
    let cfg = Config::from_toml_and_secrets(toml, secrets)?;

    assert_eq!(
        cfg.server.public_base_url_trimmed(),
        "https://ctx.example.com:8443"
    );
    assert_eq!(cfg.server.public_host()?, "ctx.example.com:8443");
    assert_eq!(
        cfg.auth.providers[0].internal_url_trimmed(),
        Some("http://127.0.0.1:8080")
    );
    assert_eq!(
        cfg.auth
            .external_as
            .introspection_url
            .as_ref()
            .map(url::Url::as_str),
        Some("http://127.0.0.1:8080/oauth/introspect")
    );
    Ok(())
}

#[test]
fn the_old_names_of_the_connected_account_settings_mean_the_new_ones() -> anyhow::Result<()> {
    let load = |connectors: &str| {
        let toml = format!(
            "[server]\npublic_base_url = \"https://ctx.example.com\"\n[auth.provider]\nissuer = \"https://auth.example.com/auth/v1\"\nclient_id = \"myctx-console\"\n{connectors}"
        );
        Config::from_toml_and_secrets(&toml, minimal_secrets())
    };
    let rest =
        "enabled = false\npoll_tick = \"45s\"\nallowed_private_hosts = [\"mail.example.com\"]\n";
    let new = load(&format!(
        "[connectors]\nmax_connected_accounts_per_user = 7\n{rest}"
    ))?;
    assert_eq!(
        new.connectors.max_connected_accounts_per_user.into_inner(),
        7
    );
    ["plugins", "sources"].into_iter().try_for_each(|name| {
        let old = load(&format!("[{name}]\nmax_{name}_per_user = 7\n{rest}"))?;
        assert_eq!(
            format!("{:?}", old.connectors),
            format!("{:?}", new.connectors)
        );
        let both =
            format!("[connectors]\nmax_connected_accounts_per_user = 7\nmax_{name}_per_user = 7\n");
        assert!(load(&both).is_err(), "{name}");
        anyhow::Ok(())
    })?;

    [
        ["connectors", "sources"],
        ["connectors", "plugins"],
        ["plugins", "sources"],
    ]
    .into_iter()
    .for_each(|[one, other]| {
        let both = load(&format!(
            "[{one}]\nenabled = true\n[{other}]\nenabled = true\n"
        ));
        let error = both.err().map(|err| err.to_string()).unwrap_or_default();
        assert!(
            error.contains(&format!("both [{one}] and [{other}]")),
            "{error}"
        );
    });
    Ok(())
}

#[test]
fn an_error_of_toml_says_where_it_is() {
    let error = Config::from_toml_and_secrets("[server]\n\n  wrong = 1", minimal_secrets())
        .err()
        .map(|err| format!("{err:#}"))
        .unwrap_or_default();
    assert!(
        error.contains("line 3, column 3: unknown field `wrong`"),
        "{error}"
    );
}

#[test]
fn an_allowed_private_host_that_is_none_is_refused_without_showing_it() -> anyhow::Result<()> {
    let load = |hosts: &str| {
        let toml = format!(
            "[server]\npublic_base_url = \"https://ctx.example.com\"\n[auth.provider]\nissuer = \"https://auth.example.com/auth/v1\"\nclient_id = \"myctx-console\"\n[connectors]\nallowed_private_hosts = {hosts}"
        );
        Config::from_toml_and_secrets(&toml, minimal_secrets())
    };
    let good = load(r#"[" Mail.Example ", "10.0.0.7", "[fd00::1]", "fd00::2"]"#)?;
    assert_eq!(good.connectors.allowed_private_hosts.len(), 4);
    [
        "",
        "[mail.example]",
        "mail.example:993",
        "10.0.0.0/24",
        "https://alice:made-up-secret@paperless.example",
    ]
    .into_iter()
    .for_each(|host| {
        let error = load(&format!("[\"10.0.0.7\", \"{host}\"]"))
            .err()
            .map(|err| format!("{err:#}"))
            .unwrap_or_default();
        assert!(
            error.contains("line 7, column 25: a host must be a name or an IP address"),
            "{error}"
        );
        assert!(!error.contains("made-up-secret"), "{error}");
        assert!(host.is_empty() || !error.contains(host), "{error}");
    });
    Ok(())
}

#[test]
fn connected_accounts_are_on_with_a_key_unless_the_settings_say_otherwise() {
    [
        (None, true, true),
        (None, false, false),
        (Some(false), true, false),
        (Some(true), false, true),
    ]
    .into_iter()
    .for_each(|(enabled, database_has_key, on)| {
        let connectors = ConnectorsConfig {
            enabled,
            ..Default::default()
        };
        assert_eq!(connectors.are_on(database_has_key), on, "{enabled:?}");
    });
}

/// Settings with these lines in `[server]` and these sections.
pub fn test_config(server: &str, sections: &str, secrets: RuntimeSecrets) -> Result<Config> {
    let toml = format!(
        r#"
[server]
bind_addr = "127.0.0.1:8090"
public_base_url = "https://ctx.example.com"
{server}

[auth.provider]
id = "rauthy"
display_name = "Rauthy"
issuer = "https://id.ts.example.com/auth/v1"
client_id = "myctx-console"

[auth.external_as]
provider = "rauthy"
scopes_supported = ["context:read", "context:write", "vault:read", "vault:write"]
required_scopes = ["context:read"]

{sections}
"#
    );
    Config::from_toml_and_secrets(&toml, secrets)
}

/// What the administrator sees when the server does not start.
fn refusal(sections: &str) -> Result<String> {
    let refused = test_config("", sections, minimal_secrets()).err();
    let error = refused.with_context(|| format!("accepted: {sections}"))?;
    Ok(format!("{error:?}"))
}

/// The accepted lines are the ends of each limit, with what else they need. The refused values are
/// just outside, with the text that says so.
#[rstest]
#[case("connectors", "max_message_bytes", &["65536"], &[("65535", "must be at least 65536, not 65535.")])]
#[case("connectors", "max_initial_messages", &["1", "500"], &[("0", "must be between 1 and 500, not 0."), ("501", "must be between 1 and 500, not 501.")])]
#[case("connectors", "max_connected_accounts_per_user", &["1", "100"], &[("0", "must be between 1 and 100, not 0."), ("101", "must be between 1 and 100, not 101.")])]
#[case("plugins", "max_plugins_per_user", &["1", "100"], &[("0", "must be between 1 and 100, not 0."), ("101", "must be between 1 and 100, not 101.")])]
#[case("sources", "max_sources_per_user", &["1", "100"], &[("0", "must be between 1 and 100, not 0."), ("101", "must be between 1 and 100, not 101.")])]
#[case("connectors", "default_poll_interval", &["'1m'", "'24h'"], &[("'59s'", "must be between 1m and 24h, not 59s."), ("'24h 1s'", "must be between 1m and 24h, not 24h 1s.")])]
#[case("sources", "default_poll_interval", &["'1m'", "'1d'"], &[("'59s'", "must be between 1m and 24h, not 59s."), ("'1d 1s'", "must be between 1m and 24h, not 24h 1s.")])]
#[case("worker", "poll_interval", &["'1s'", "'30s'"], &[("'999ms'", "must be between 1s and 30s, not 999ms."), ("'31s'", "must be between 1s and 30s, not 31s.")])]
#[case("files", "max_blob_bytes", &["1\nmax_direct_upload_bytes = 1"], &[("0", "must be at least 1, not 0.")])]
#[case("files", "max_direct_upload_bytes", &["1"], &[("0", "must be at least 1, not 0.")])]
#[case("files", "max_concurrent_transfers", &["1"], &[("0", "must be at least 1, not 0.")])]
#[case("files", "max_open_uploads_per_user", &["1", "100"], &[("0", "must be between 1 and 100, not 0."), ("101", "must be between 1 and 100, not 101.")])]
#[case("files", "upload_cutoff_bytes", &["1", "16777216"], &[("0", "must be between 1 and 16777216, not 0."), ("16777217", "must be between 1 and 16777216, not 16777217.")])]
#[case("files", "multipart_chunks_per_part", &["5", "5119\nmax_proxied_chunks_per_part = 5119"], &[("4", "must be between 5 and 5119, not 4."), ("5120", "must be between 5 and 5119, not 5120.")])]
#[case("files", "max_proxied_chunks_per_part", &["5\nmultipart_chunks_per_part = 5", "5119"], &[("4", "must be between 5 and 5119, not 4."), ("5120", "must be between 5 and 5119, not 5120.")])]
#[case("files", "download_ttl", &["'1s'", "'1h'"], &[("'999ms'", "must be between 1s and 1h, not 999ms."), ("'1h 1s'", "must be between 1s and 1h, not 1h 1s.")])]
#[case("files", "multipart_session_ttl", &["'1m'", "'7d'"], &[("'59s'", "must be between 1m and 7d, not 59s."), ("'7d 1s'", "must be between 1m and 7d, not 168h 1s.")])]
#[case("auth.sessions", "idle_ttl", &["'1s'"], &[("'999ms'", "must be at least 1s, not 999ms.")])]
#[case("auth.sessions", "fresh_auth_ttl", &["'1s'"], &[("'999ms'", "must be at least 1s, not 999ms.")])]
#[case("auth.sessions", "eligibility_recheck_ttl", &["'1s'"], &[("'999ms'", "must be at least 1s, not 999ms.")])]
#[case(
    "auth.sessions",
    "absolute_ttl",
    &["'1s'\nidle_ttl = '1s'\nfresh_auth_ttl = '1s'\neligibility_recheck_ttl = '1s'"],
    &[("'999ms'", "must be at least 1s, not 999ms.")]
)]
fn a_setting_has_a_limit(
    #[case] table: &str,
    #[case] setting: &str,
    #[case] accepted: &[&str],
    #[case] refused: &[(&str, &str)],
) -> Result<()> {
    accepted.iter().try_for_each(|value| {
        let lines = format!("[{table}]\n{setting} = {value}");
        test_config("", &lines, minimal_secrets()).map(drop)
    })?;
    refused.iter().try_for_each(|(value, text)| {
        let error = refusal(&format!("[{table}]\n{setting} = {value}"))?;
        assert!(error.contains(setting), "{error}");
        assert!(error.contains(text), "{error}");
        Ok(())
    })
}

#[rstest]
#[case("db_max_connections", &["1", "18"], &[("0", "must be at least 1, not 0.")])]
#[case("db_file_pool_connections", &["1", "12"], &[("0", "must be at least 1, not 0.")])]
#[case("db_statement_timeout", &["'0s'", "'1ms'", "'24h'"], &[("'999us'", "must be between 1ms and 24h, or 0s for no limit, not 999µs."), ("'24h 1ms'", "must be between 1ms and 24h, or 0s for no limit, not 24h 1ms.")])]
#[case("db_file_statement_timeout", &["'0s'", "'1ms'", "'24h'"], &[("'999us'", "must be between 1ms and 24h, or 0s for no limit, not 999µs."), ("'24h 1ms'", "must be between 1ms and 24h, or 0s for no limit, not 24h 1ms.")])]
fn a_setting_of_the_database_has_a_limit(
    #[case] setting: &str,
    #[case] accepted: &[&str],
    #[case] refused: &[(&str, &str)],
) -> Result<()> {
    let load = |value: &str| test_config(&format!("{setting} = {value}"), "", minimal_secrets());
    accepted
        .iter()
        .try_for_each(|value| load(value).map(drop))?;
    refused.iter().try_for_each(|(value, text)| {
        let error = format!("{:?}", load(value).err().context("accepted")?);
        assert!(error.contains(setting), "{error}");
        assert!(error.contains(text), "{error}");
        Ok(())
    })
}

#[test]
fn both_pools_together_stay_below_the_limit_of_the_proxy() {
    let load = |main: u32, files: u32| {
        let server = format!("db_max_connections = {main}\ndb_file_pool_connections = {files}");
        test_config(&server, "", minimal_secrets())
    };
    assert!(load(18, 2).is_ok());
    assert!(load(18, 3).is_err());
    assert!(load(u32::MAX, 1).is_err(), "the sum does not fit into u32");
}

#[rstest]
#[case("upload_cutoff_bytes", &["1", "16777216"], &[("0", "must be between 1 and 16777216, not 0."), ("16777217", "must be between 1 and 16777216, not 16777217.")])]
#[case("chunks_per_part", &["5", "64"], &[("4", "must be between 5 and 5119, not 4."), ("5120", "must be between 5 and 5119, not 5120.")])]
#[case("request_timeout", &["'1ns'"], &[("'0m'", "must be more than 0, not 0s.")])]
#[case("connect_timeout", &["'1ns'"], &[("'0m'", "must be more than 0, not 0s.")])]
fn a_setting_of_a_store_has_a_limit(
    #[case] setting: &str,
    #[case] accepted: &[&str],
    #[case] refused: &[(&str, &str)],
) -> Result<()> {
    accepted
        .iter()
        .try_for_each(|value| s3_store_with(&format!("{setting} = {value}")).map(drop))?;
    refused.iter().try_for_each(|(value, text)| {
        let refused = s3_store_with(&format!("{setting} = {value}")).err();
        let error = format!("{:?}", refused.context("accepted")?);
        assert!(
            error.contains(&format!("invalid files.stores.myb2.{setting}")),
            "{error}"
        );
        assert!(error.contains(text), "{error}");
        Ok(())
    })
}

#[rstest]
#[case("active_gen = 1", "active_gen = 0", "active_gen")]
#[case("id = 1", "id = 0", "generations[].id")]
fn a_generation_is_not_0(
    #[case] from: &str,
    #[case] to: &str,
    #[case] setting: &str,
) -> Result<()> {
    let error = s3_store_changed(from, to).err().context("accepted")?;
    assert_eq!(
        format!("{error:#}"),
        format!("files.stores.myb2.encryption.{setting} must be at least 1, not 0")
    );
    Ok(())
}

#[test]
fn the_smallest_part_has_room_for_five_chunks() -> Result<()> {
    let load = |bytes: u64| {
        s3_store_with(&format!("provider_max_part_bytes = {bytes}")).map_err(|e| format!("{e:?}"))
    };
    // Five chunks fit, but the default of `max_proxied_chunks_per_part` does not.
    let error = load(5_243_240).err().context("accepted")?;
    assert!(error.contains("provider ceiling (5)"), "{error}");
    let error = load(5_243_239).err().context("accepted")?;
    assert!(
        error.contains("invalid files.stores.myb2.provider_max_part_bytes")
            && error.contains("must be at least 5243240, not 5243239."),
        "{error}"
    );
    Ok(())
}

/// The settings with an S3 store that has these lines.
fn s3_store_with(lines: &str) -> Result<Config> {
    s3_store_changed("type = \"s3\"", &format!("type = \"s3\"\n{lines}"))
}

fn s3_store_changed(from: &str, to: &str) -> Result<Config> {
    let recipient = myctx_test_basics::test_pq_age_recipient(42)?;
    let id = StoreId::now_v7().to_string();
    let block = s3_store_block(
        "myb2",
        "https://s3.example.com",
        "bkt",
        "prod",
        &id,
        &recipient,
    );
    let block = block.replacen(from, to, 1);
    let sections = format!("[files]\ndefault_store = \"myb2\"\n{block}");
    test_config("", &sections, s3_test_secrets(&["myb2"])?)
}

#[cfg(unix)]
#[rstest]
#[case::main_key("MYCTX_MAIN_KEY_FILE", false)]
#[case::sign_in("MYCTX_CLIENT_FILE", false)]
#[case::introspection("MYCTX_INTROSPECT_FILE", false)]
#[case::s3_id("MYCTX_STORE_MYB2_ACCESS_KEY_ID_FILE", false)]
#[case::s3_secret("MYCTX_STORE_MYB2_SECRET_ACCESS_KEY_FILE", false)]
#[case::s3_token("MYCTX_STORE_MYB2_SESSION_TOKEN_FILE", false)]
#[case::s3_id_of_the_only_store("MYCTX_S3_ACCESS_KEY_ID_FILE", false)]
#[case::store_keys("MYCTX_STORE_MYB2_IDENTITIES_FILE", false)]
#[case::shared_store_keys("MYCTX_BLOBS_IDENTITIES_FILE", false)]
// `prepare.py` writes this file with mode 0444, because the user in the container is not its owner.
#[case::database("MYCTX_DB_URL_FILE", true)]
fn a_secret_that_others_can_read_is_refused_at_the_start(
    #[case] variable: &str,
    #[case] may_be_open: bool,
) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    let mut auth = Config::from_toml_and_secrets(&base_toml(""), minimal_secrets())?.auth;
    auth.providers[0].client_auth = ClientAuthMethod::ClientSecretBasic;
    auth.providers[0].client_secret_env = Some("MYCTX_CLIENT".to_owned());
    auth.external_as.introspect = true;
    auth.external_as.introspection_client_secret_env = Some("MYCTX_INTROSPECT".to_owned());
    let stores = [StoreName::try_new("myb2")?];
    let dir = tempfile::tempdir()?;
    let (private, _public) = new_identity()?;
    // Any text can be a password, but the keys are checked.
    let secret = private.as_ref().expose();
    let path = secret_file(&dir, "secret", secret)?;
    let encrypted = encrypted_stores(&[&stores[0]]);
    let load = || {
        load_runtime_secrets_with(&auth, &stores, &encrypted, EmbeddingMode::Off, |name| {
            match name {
                name if name == variable => Some(path.clone()),
                "MYCTX_DB_URL" => Some("postgres://127.0.0.1/context".to_owned()),
                "MYCTX_CLIENT" | "MYCTX_INTROSPECT" => Some("DEMO-client".to_owned()),
                "MYCTX_S3_ACCESS_KEY_ID" | "MYCTX_S3_SECRET_ACCESS_KEY" => {
                    Some("DEMO-s3".to_owned())
                }
                // Without these, the server takes the ones for all stores.
                "MYCTX_STORE_MYB2_ACCESS_KEY_ID" | "MYCTX_STORE_MYB2_SECRET_ACCESS_KEY"
                    if variable.starts_with("MYCTX_STORE_") =>
                {
                    Some("DEMO-s3".to_owned())
                }
                _ => None,
            }
        })
    };
    load()?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o444))?;
    let loaded = load();
    if may_be_open {
        loaded?;
        return Ok(());
    }
    let error = loaded
        .err()
        .context("a file that others can read was used")?;
    let shown = format!("{error:#}");
    assert!(shown.contains(variable) && shown.contains(&path), "{shown}");
    assert!(shown.contains("0444") && shown.contains("0600"), "{shown}");
    assert!(!shown.contains(secret), "{shown}");
    Ok(())
}

/// Without this, a server with the old setting would say that it has no key.
#[rstest]
#[case::key("MYCTX_SERVER_KEY", "MYCTX_MAIN_KEY")]
#[case::file("MYCTX_SERVER_KEY_FILE", "MYCTX_MAIN_KEY_FILE")]
fn the_old_name_of_the_main_key_is_refused(#[case] old: &str, #[case] new: &str) -> Result<()> {
    let auth = Config::from_toml_and_secrets(&base_toml(""), minimal_secrets())?.auth;
    let dir = tempfile::tempdir()?;
    let ((old_key, _), (new_key, new_public)) = (new_identity()?, new_identity()?);
    let value = |name: &str, key: &str| -> Result<String> {
        if new.ends_with("_FILE") {
            secret_file(&dir, name, key)
        } else {
            Ok(key.to_owned())
        }
    };
    let old_value = value("old", old_key.as_ref().expose())?;
    let new_value = value("new", new_key.as_ref().expose())?;
    let load = |settings: &[(&str, &str)]| {
        load_runtime_secrets_with(&auth, &[], &BTreeMap::new(), EmbeddingMode::Off, |asked| {
            [("MYCTX_DB_URL", "postgres://127.0.0.1/context")]
                .iter()
                .chain(settings)
                .find(|(name, _)| *name == asked)
                .map(|(_, value)| (*value).to_owned())
        })
    };
    let old = (old, old_value.as_str());
    // Compose passes on a setting that is not in `.env` as an empty one.
    [&[old][..], &[old, (new, "")]]
        .into_iter()
        .try_for_each(|settings| {
            let error = load(settings).err().context("the old name was accepted")?;
            let shown = format!("{error:#}");
            assert!(
                shown.contains(&format!("{} has a new name: {new}.", old.0)),
                "{shown}"
            );
            assert!(!shown.contains(old_key.as_ref().expose()), "{shown}");
            anyhow::Ok(())
        })?;
    let both = load(&[old, (new, &new_value)])?;
    let main_key = both.main_key.context("no main key")?;
    assert_eq!(main_key.recipients()?, [new_public]);
    assert!(load(&[])?.main_key.is_none());
    Ok(())
}

/// The container setups always name a file, also if the person has set a key.
#[test]
fn a_main_key_that_a_person_sets_counts_before_the_file() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let ((in_file, file_public), (set, set_public)) = (new_identity()?, new_identity()?);
    let file = secret_file(&dir, "main_key", in_file.as_ref().expose())?;
    let missing = dir.path().join("missing").display().to_string();
    let set = set.as_ref().expose();
    let settings = |value: &str, file: &str| {
        let (value, file) = (value.to_owned(), file.to_owned());
        move |name: &str| match name {
            "MYCTX_MAIN_KEY" => Some(value.clone()),
            "MYCTX_MAIN_KEY_FILE" => Some(file.clone()),
            _ => None,
        }
    };
    // Compose passes on a setting that is not in `.env` as an empty one.
    [
        (set, &file, Some(&set_public), false),
        (set, &missing, Some(&set_public), false),
        ("", &file, Some(&file_public), false),
        ("", &missing, None, true),
    ]
    .into_iter()
    .try_for_each(|(value, file, public, is_missing)| {
        let lookup = settings(value, file);
        let found = missing_main_key_file_with(&lookup);
        assert_eq!(found, is_missing.then(|| PathBuf::from(file)));
        let key = find_main_key(&lookup);
        match public {
            Some(public) => {
                let key = key?.context("no main key")?;
                assert_eq!(key.recipients()?, std::slice::from_ref(public));
            }
            None => assert!(key.is_err()),
        }
        anyhow::Ok(())
    })
}

/// `takes_old` is whether a classical key is enough. No key takes a text that is not a key.
#[rstest]
#[case::main_key("MYCTX_MAIN_KEY", "legacy-read-only", false)]
#[case::new_store("MYCTX_STORE_LOCAL_ENC_IDENTITIES", "pq-required", false)]
#[case::all_stores("MYCTX_BLOBS_IDENTITIES", "pq-required", false)]
#[case::old_store("MYCTX_STORE_LOCAL_ENC_IDENTITIES", "legacy-read-only", true)]
fn a_wrong_private_key_is_refused_at_the_start(
    #[case] variable: &str,
    #[case] policy: &str,
    #[case] takes_old: bool,
) -> Result<()> {
    let public = myctx_test_basics::test_pq_age_recipient(81)?;
    let id = StoreId::now_v7().to_string();
    // An old store cannot be the default one.
    let toml = wrap_files_toml(&format!(
        "[files]\ndefault_store = \"local\"\n[files.stores.local]\ntype = \"local\"\nblob_dir = \"/tmp/lc-plain\"\n{}",
        local_enc_store_block("local_enc", "/tmp/lc-keys", &id, &public, policy),
    ));
    let config = Config::from_toml_and_secrets(&toml, local_enc_test_secrets(&["local_enc"])?)?;
    let load = |name: &str, value: &str| {
        load_runtime_secrets_with(
            &config.auth,
            &[],
            &config.files.encrypted_stores(),
            EmbeddingMode::Off,
            |asked| match asked {
                "MYCTX_DB_URL" => Some("postgres://127.0.0.1/context".to_owned()),
                asked => (asked == name).then(|| value.to_owned()),
            },
        )
    };
    let dir = tempfile::tempdir()?;
    let file_variable = format!("{variable}_FILE");
    let refused = |key: &str| {
        let file = secret_file(&dir, "key", key)?;
        [(variable, key), (file_variable.as_str(), file.as_str())]
            .into_iter()
            .try_for_each(|(name, value)| {
                let error = load(name, value).err().context("a wrong key was used")?;
                let shown = format!("{error:#}");
                assert!(shown.contains(name) && !shown.contains(key), "{shown}");
                assert_eq!(shown.contains(&file), value == file, "{shown}");
                anyhow::Ok(())
            })
    };
    refused("DEMO-not-a-key")?;
    let old = myctx_test_basics::test_encode_bech32("age-secret-key-", &[7; 32])?.to_uppercase();
    if takes_old {
        load(variable, &old)?;
        return Ok(());
    }
    refused(&old)
}

#[cfg(unix)]
#[rstest]
#[case("DEMO-token\n", 0o600, None)]
#[case("DEMO-token\n", 0o644, Some("0644"))]
#[case(" \n", 0o600, Some(": it is empty"))]
#[case("DEMO-token\nDEMO-other\n", 0o600, Some("such as a line break"))]
fn a_wrong_token_is_refused_only_with_embeddings_on(
    #[case] token: &str,
    #[case] mode: u32,
    #[case] refused: Option<&str>,
) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir()?;
    let path = secret_file(&dir, "token", token)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(mode))?;
    let load = |mode| {
        let mut config = Config::from_toml_and_secrets(&base_toml(""), minimal_secrets())?;
        config.embeddings.mode = mode;
        config.secrets = load_runtime_secrets_with(
            &config.auth,
            &[],
            &BTreeMap::new(),
            mode,
            |key| match key {
                "MYCTX_DB_URL" => Some("postgres://127.0.0.1/context".into()),
                "MYCTX_EMBEDDING_PROVIDER" => Some("novita".into()),
                "MYCTX_EMBEDDING_TOKEN_FILE" => Some(path.clone()),
                _ => None,
            },
        )?;
        config.verify_runtime_prereqs()?;
        anyhow::Ok(config)
    };
    load(EmbeddingMode::Off)?;
    let started = load(EmbeddingMode::Hybrid);
    let Some(reason) = refused else {
        let config = started?;
        let shown = format!("{config:?} {:?}", crate::search::search_options(&config));
        assert_eq!(
            shown.matches("EmbeddingToken([REDACTED])").count(),
            2,
            "{shown}"
        );
        assert!(!shown.contains("DEMO"), "{shown}");
        return Ok(());
    };
    let shown = format!("{:#}", started.err().context("the token was accepted")?);
    assert!(shown.contains(&path) && shown.contains(reason), "{shown}");
    assert!(!shown.contains("DEMO"), "{shown}");
    Ok(())
}

#[cfg(unix)]
type LoadKey = fn(Option<&str>) -> Result<Option<Vec<u8>>>;

#[cfg(unix)]
#[test]
fn an_old_key_from_an_option_names_it_in_errors() -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir()?;
    let good = secret_file(&dir, "good", &format!("{}\n", "08".repeat(32)))?;
    let malformed = secret_file(&dir, "malformed", "DEMO")?;
    let open = secret_file(&dir, "open", &"08".repeat(32))?;
    fs::set_permissions(&open, fs::Permissions::from_mode(0o644))?;
    let loaders: [(&str, LoadKey); 2] = [
        ("--secrets-key-file", |file| {
            Ok(load_old_secrets_key(file)?.map(|key| key.as_ref().expose().to_vec()))
        }),
        ("--sources-key-file", |file| {
            Ok(load_old_sources_key(file)?.map(|key| key.as_ref().expose().to_vec()))
        }),
    ];
    loaders.into_iter().try_for_each(|(option, load)| {
        assert_eq!(load(Some(&good))?.context("key")?, [8; 32]);
        [(&malformed, "64 hex"), (&open, "0644")]
            .into_iter()
            .try_for_each(|(file, reason)| {
                let shown = format!("{:#}", load(Some(file)).err().context("accepted")?);
                assert!(
                    [option, file, reason]
                        .iter()
                        .all(|part| shown.contains(part)),
                    "{shown}"
                );
                assert!(!shown.contains("DEMO"), "{shown}");
                Ok(())
            })
    })
}
