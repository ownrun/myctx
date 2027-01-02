//! Read complete settings through the public interface, including the examples that ship with myctx.

mod auth;
mod cli_loaders;
mod files;
mod fixtures;
mod limits;
mod reading;
mod server;

use std::fs;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};
use myctx_config::{
    ClientAuthMethod, Config, DEFAULT_ALLOWED_ORIGINS, ProviderRegistrationMode, RuntimeSecrets,
};
use myctx_types::{AuthScope, StoreId};
use rstest::rstest;

use crate::fixtures::{base_toml, s3_store_block, store_test_secrets, texts};

#[rstest]
#[case::omitted("")]
#[case::empty("[auth.sessions]\n[files]\n[connectors]\n[worker]")]
fn omitted_and_empty_tables_use_the_same_defaults(#[case] tables: &str) -> Result<()> {
    let config = Config::from_toml_and_secrets(&base_toml(tables), RuntimeSecrets::default())?;
    let server = config.server;
    assert_eq!(server.bind_addr.to_string(), "127.0.0.1:8090");
    assert_eq!(server.db_max_connections.into_inner(), 8);
    assert_eq!(server.db_file_pool_connections.into_inner(), 2);
    assert_eq!(
        server.db_statement_timeout.into_inner(),
        Duration::from_secs(10)
    );
    assert_eq!(
        server.db_file_statement_timeout.into_inner(),
        Duration::from_secs(30)
    );
    assert_eq!(server.mcp_max_concurrent.into_inner(), 16);
    assert_eq!(server.mcp_max_request_body_bytes, 2_097_152);
    assert_eq!(
        server.mcp_request_timeout.into_inner(),
        Duration::from_secs(30)
    );
    assert_eq!(
        server.file_request_timeout.into_inner(),
        Duration::from_secs(120)
    );
    assert_eq!(server.trash_days, 30);
    assert_eq!(config.auth.sessions, Default::default());

    let files = config.files;
    assert_eq!(files.max_blob_bytes.into_inner(), 99_614_720);
    assert_eq!(files.max_direct_upload_bytes.into_inner(), 1_048_576);
    assert_eq!(files.download_ttl.into_inner(), Duration::from_secs(300));
    assert_eq!(files.upload_ttl.into_inner(), Duration::from_secs(600));
    assert_eq!(files.max_inline_image_bytes, 4_194_304);
    assert!(files.allow_inline_images);
    assert_eq!(files.max_concurrent_transfers.into_inner(), 16);
    assert_eq!(files.max_capabilities.into_inner(), 10_000);
    assert_eq!(files.max_open_uploads_per_user.into_inner(), 8);

    let connectors = config.connectors;
    assert_eq!(
        connectors.default_poll_interval.into_inner(),
        Duration::from_secs(300)
    );
    assert_eq!(connectors.max_message_bytes.into_inner(), 26_214_400);
    assert_eq!(connectors.max_initial_messages.into_inner(), 50);
    assert_eq!(connectors.max_connected_accounts_per_user.into_inner(), 10);
    assert_eq!(
        config.worker.poll_interval.into_inner(),
        Duration::from_secs(2)
    );
    Ok(())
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
    let cfg = Config::from_toml_and_secrets(toml, RuntimeSecrets::default())?;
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
    assert_eq!(cfg.auth.providers[0].groups_claim.as_ref(), "groups");
    assert_eq!(cfg.auth.external_as.provider_id.as_str(), "rauthy");
    assert_eq!(
        cfg.auth.external_as.issuer.as_str(),
        "https://auth.example.com/auth/v1"
    );
    assert_eq!(
        texts(&cfg.auth.external_as.scopes_supported),
        ["context:read", "context:write"]
    );
    assert_eq!(
        texts(&cfg.auth.external_as.required_scopes),
        ["context:read"]
    );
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
            Config::from_toml_and_secrets(toml, RuntimeSecrets::default()).is_err(),
            "legacy case #{idx} should have been rejected"
        );
    });
}

#[test]
fn shipped_example_configs_and_rauthy_bootstrap_are_valid() -> Result<()> {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");

    // 1. Primary example config (`self-hosting/config.toml`) must parse unconditionally.
    let main_example_path = repo_root.join("self-hosting/config.toml");
    let main_toml = fs::read_to_string(&main_example_path)
        .with_context(|| format!("missing {}", main_example_path.display()))?;
    let main_cfg = Config::from_toml_and_secrets(&main_toml, RuntimeSecrets::default())?;
    assert!(main_cfg.server.db_url.is_some());
    assert_eq!(main_cfg.auth.external_as.provider_id.as_str(), "rauthy");
    assert_eq!(
        texts(&main_cfg.auth.external_as.required_scopes),
        ["context:read"]
    );
    assert_eq!(
        main_cfg.auth.external_as_provider().registration,
        ProviderRegistrationMode::Group
    );
    assert_eq!(
        texts(&main_cfg.auth.external_as_provider().allowed_groups),
        ["myctx"]
    );

    // 2. Rauthy external-AS integration config + bootstrap JSON files must parse and cross-check.
    let rauthy_dir = repo_root.join("demo");
    let compose = fs::read_to_string(rauthy_dir.join("docker-compose.yml"))?;
    // The lines under this variable, without their indentation.
    let (_, inline) = compose
        .split_once("MYCTX_CONFIG_TOML: |\n")
        .context("the demo has no settings")?;
    let rauthy_toml: String = inline
        .split_inclusive('\n')
        .map_while(|line| {
            line.strip_prefix("        ")
                .or((line == "\n").then_some(line))
        })
        .collect();
    let rauthy_cfg = Config::from_toml_and_secrets(&rauthy_toml, RuntimeSecrets::default())?;
    assert!(rauthy_cfg.server.db_url.is_some());
    assert_eq!(
        texts(&rauthy_cfg.auth.external_as.required_scopes),
        ["context:read", "context:write"]
    );
    let provider = rauthy_cfg.auth.external_as_provider();
    assert_eq!(provider.id_str(), "rauthy");
    assert_eq!(provider.registration, ProviderRegistrationMode::Group);
    assert_eq!(texts(&provider.allowed_groups), ["myctx"]);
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
            if AuthScope::parse_external(supported.as_ref()).is_some() {
                assert!(
                    scope_names.contains(&supported.as_ref()),
                    "scope {supported:?} of the demo is missing from bootstrap/scopes.json"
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
        .find(|c| c["id"].as_str() == Some(provider.client_id.as_ref()))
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
            group_names.contains(&required_group.as_ref()),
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

#[cfg(unix)]
#[test]
fn remote_only_verify_runtime_prereqs_skips_local_blob_dir() -> anyhow::Result<()> {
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

    let cfg = Config::from_toml_and_secrets(&toml, store_test_secrets(&["myb2"])?)?;
    assert_eq!(cfg.files.local_stores().count(), 0);

    cfg.verify_runtime_prereqs()
}
