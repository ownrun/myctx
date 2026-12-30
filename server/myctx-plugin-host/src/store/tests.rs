use myctx_db::Keys;
use myctx_plugin_api::Login;
use myctx_schema_tests::new_database_key;
use myctx_types::{PluginUuid, UserId};
use uuid::Uuid;

use super::*;
use crate::crypto::LoginBinding;

#[rstest::rstest]
// 300s base poll interval doubles up to 2^6 = 64x (19200s <= 21600s)
#[case::base300_err0(300, 0, 300)]
#[case::base300_err1(300, 1, 600)]
#[case::base300_err2(300, 2, 1_200)]
#[case::base300_err3(300, 3, 2_400)]
#[case::base300_err4(300, 4, 4_800)]
#[case::base300_err5(300, 5, 9_600)]
#[case::base300_err6(300, 6, 19_200)]
#[case::base300_err10(300, 10, 19_200)]
#[case::base300_err_max(300, i16::MAX, 19_200)]
// 600s base hits the 6h (21_600s) cap at 6 consecutive errors
#[case::base600_err5(600, 5, 19_200)]
#[case::base600_err6_capped(600, 6, MAX_ERROR_BACKOFF.as_secs())]
#[case::base600_err50_capped(600, 50, MAX_ERROR_BACKOFF.as_secs())]
// Clamps low base (< 60s), defensive negative counts, and high base
#[case::low_base_clamped(10, 0, 60)]
#[case::negative_errors_clamped(300, -5, 300)]
#[case::high_base_capped(86_400, 0, MAX_ERROR_BACKOFF.as_secs())]
fn compute_error_backoff_cases(
    #[case] base_secs: u64,
    #[case] consecutive_errors: i16,
    #[case] expected: u64,
) {
    assert_eq!(
        compute_error_backoff(
            std::time::Duration::from_secs(base_secs),
            consecutive_errors
        ),
        std::time::Duration::from_secs(expected)
    );
}

#[test]
fn paperless_triage_table_defines_both_plugin_bound_check_patterns() {
    let sql = include_str!("../../../../database/sql/tables/14_plugins.sql");
    assert!(sql.contains("kind context.plugin_kind"));
    assert!(sql.contains("chk_ingest_triage_external_key"));
    assert!(sql.contains("^email:[0-9a-f]{32}:[0-9a-f]{24}$"));
    assert!(sql.contains("^paperless:[0-9a-f]{32}:[0-9]{1,12}$"));
    assert!(sql.contains("replace(plugin_id::text, '-', '')"));
}

#[test]
fn a_login_opens_only_for_its_plugin_owner_and_server() -> anyhow::Result<()> {
    let keys = Keys::from(new_database_key()?.1);
    let (plugin, owner) = (PluginUuid::now_v7(), UserId::from_non_nil(Uuid::now_v7())?);
    let endpoint = "imap:imap.example.com:993:implicit";
    let binding = LoginBinding::new(plugin, owner, endpoint);
    let password = Login::of(&serde_json::json!({ "password": "app-password" }))?;
    let login = binding.seal(&keys, &password)?;
    let open = |plugin, owner, endpoint: &str| {
        LoginBinding::new(plugin, owner, endpoint).open(&keys, &login)
    };
    let opened = open(plugin, owner, endpoint)?;
    assert_eq!(opened.as_json(), password.as_json());
    assert!(open(PluginUuid::now_v7(), owner, endpoint).is_err());
    let other = UserId::from_non_nil(Uuid::now_v7())?;
    assert!(open(plugin, other, endpoint).is_err());
    [
        "imap:evil.example.com:993:implicit",
        "paperless:https://imap.example.com",
    ]
    .into_iter()
    .for_each(|endpoint| assert!(open(plugin, owner, endpoint).is_err(), "{endpoint}"));
    assert!(binding.open(&Keys::default(), &login).is_err());
    Ok(())
}

#[test]
fn a_part_of_a_plugin_opens_only_as_itself() -> anyhow::Result<()> {
    let keys = Keys::from(new_database_key()?.1);
    let (plugin, owner) = (PluginUuid::now_v7(), UserId::from_non_nil(Uuid::now_v7())?);
    let binding = LoginBinding::new(plugin, owner, "bitwarden:https://vault.example.com");
    let list = binding.seal_part(&keys, "list", &b"{}"[..].into())?;
    assert_eq!(binding.open_part(&keys, "list", &list)?.expose(), b"{}");
    assert!(binding.open_part(&keys, "other", &list).is_err());
    assert!(binding.open(&keys, &list).is_err());
    let login = binding.seal(&keys, &Login::of(&serde_json::json!({}))?)?;
    assert!(binding.open_part(&keys, "list", &login).is_err());
    let moved = LoginBinding::new(plugin, owner, "bitwarden:https://evil.example.com");
    assert!(moved.open_part(&keys, "list", &list).is_err());
    Ok(())
}
