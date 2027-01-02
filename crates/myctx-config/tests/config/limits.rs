use std::time::Duration;

use anyhow::{Context, Result};
use myctx_config::{Config, RuntimeSecrets, parse_config_duration};
use rstest::rstest;

use crate::fixtures::test_config;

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
    let cfg = Config::from_toml_and_secrets(toml, RuntimeSecrets::default())?;
    assert_eq!(
        cfg.server.db_statement_timeout.into_inner(),
        Duration::from_millis(1500)
    );
    assert_eq!(
        cfg.server.db_file_statement_timeout.into_inner(),
        Duration::from_secs(45)
    );
    assert_eq!(
        cfg.server.mcp_request_timeout.into_inner(),
        Duration::from_secs(45)
    );
    assert_eq!(
        cfg.server.file_request_timeout.into_inner(),
        Duration::from_secs(180)
    );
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
    assert_eq!(cfg.files.upload_ttl.into_inner(), Duration::from_secs(900));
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
            Config::from_toml_and_secrets(legacy, RuntimeSecrets::default()).is_err(),
            "expected legacy key rejection for:\n{legacy}"
        );
    });

    Ok(())
}

/// What the administrator sees when the server does not start.
fn refusal(sections: &str) -> Result<String> {
    let refused = test_config("", sections, RuntimeSecrets::default()).err();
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
#[case("files", "upload_ttl", &["'1s'", "'30d'"], &[("'0s'", "must be at least 1s, not 0s."), ("'999ms'", "must be at least 1s, not 999ms.")])]
#[case("files", "max_capabilities", &["1"], &[("0", "must be at least 1, not 0.")])]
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
        test_config("", &lines, RuntimeSecrets::default()).map(drop)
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
#[case("mcp_max_concurrent", &["1"], &[("0", "must be at least 1, not 0.")])]
#[case("mcp_request_timeout", &["'1ns'"], &[("'0s'", "must be more than 0, not 0s.")])]
#[case("file_request_timeout", &["'1ns'"], &[("'0s'", "must be more than 0, not 0s.")])]
fn a_setting_of_the_server_has_a_limit(
    #[case] setting: &str,
    #[case] accepted: &[&str],
    #[case] refused: &[(&str, &str)],
) -> Result<()> {
    let load = |value: &str| {
        test_config(
            &format!("{setting} = {value}"),
            "",
            RuntimeSecrets::default(),
        )
    };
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
fn a_session_ends_at_the_latest_with_its_sign_in() -> Result<()> {
    let error = refusal("[auth.sessions]\nidle_ttl = '30d'\nabsolute_ttl = '7d'")?;
    let text = "auth.sessions.idle_ttl must be at most absolute_ttl, which is 7d, not 30d";
    assert!(error.contains(text), "{error}");
    Ok(())
}

#[test]
fn both_pools_together_stay_below_the_limit_of_the_proxy() {
    let load = |main: u32, files: u32| {
        let server = format!("db_max_connections = {main}\ndb_file_pool_connections = {files}");
        test_config(&server, "", RuntimeSecrets::default())
    };
    assert!(load(18, 2).is_ok());
    assert!(load(18, 3).is_err());
    assert!(load(u32::MAX, 1).is_err(), "the sum does not fit into u32");
}
