use myctx_connector_api::Login;
use myctx_sealing::Keys;
use myctx_test_database::new_data_key;
use myctx_types::{ConnectedAccountEndpoint, ConnectedAccountUuid, ConnectorKind, UserId};
use uuid::Uuid;

use crate::crypto::LoginBinding;

#[test]
fn paperless_triage_table_defines_both_connected_account_bound_check_patterns() {
    let sql = include_str!("../../../../crates/myctx-schema/sql/tables/14_connected_accounts.sql");
    assert!(sql.contains("kind context.connector_kind"));
    assert!(sql.contains("chk_ingest_triage_external_key"));
    assert!(sql.contains("^email:[0-9a-f]{32}:[0-9a-f]{24}$"));
    assert!(sql.contains("^paperless:[0-9a-f]{32}:[0-9]{1,12}$"));
    assert!(sql.contains("replace(connected_account_id::text, '-', '')"));
}

#[test]
fn a_login_opens_only_for_its_connected_account_owner_and_server() -> anyhow::Result<()> {
    let keys = Keys::from(new_data_key()?.1);
    let (connected_account, owner) = (
        ConnectedAccountUuid::now_v7(),
        UserId::from_non_nil(Uuid::now_v7())?,
    );
    let mailbox = |server| ConnectedAccountEndpoint::of(ConnectorKind::Imap, server);
    let endpoint = &mailbox("imap.example.com:993:implicit");
    let binding = LoginBinding::new(connected_account, owner, endpoint);
    let password = Login::of(&serde_json::json!({ "password": "app-password" }))?;
    let login = binding.seal(&keys, &password)?;
    let open = |connected_account, owner, endpoint: &ConnectedAccountEndpoint| {
        LoginBinding::new(connected_account, owner, endpoint).open(&keys, &login)
    };
    let opened = open(connected_account, owner, endpoint)?;
    assert_eq!(opened.as_json(), password.as_json());
    assert!(open(ConnectedAccountUuid::now_v7(), owner, endpoint).is_err());
    let other = UserId::from_non_nil(Uuid::now_v7())?;
    assert!(open(connected_account, other, endpoint).is_err());
    [
        mailbox("evil.example.com:993:implicit"),
        ConnectedAccountEndpoint::of(ConnectorKind::Paperless, "imap.example.com:993:implicit"),
    ]
    .into_iter()
    .for_each(|endpoint| {
        assert!(
            open(connected_account, owner, &endpoint).is_err(),
            "{endpoint}"
        )
    });
    assert!(binding.open(&Keys::default(), &login).is_err());
    Ok(())
}

#[test]
fn a_part_of_a_connected_account_opens_only_as_itself() -> anyhow::Result<()> {
    let keys = Keys::from(new_data_key()?.1);
    let (connected_account, owner) = (
        ConnectedAccountUuid::now_v7(),
        UserId::from_non_nil(Uuid::now_v7())?,
    );
    let vault = |server| ConnectedAccountEndpoint::of(ConnectorKind::Bitwarden, server);
    let binding = LoginBinding::new(
        connected_account,
        owner,
        &vault("https://vault.example.com"),
    );
    let list = binding.seal_part(&keys, "list", &b"{}"[..].into())?;
    assert_eq!(binding.open_part(&keys, "list", &list)?.expose(), b"{}");
    assert!(binding.open_part(&keys, "other", &list).is_err());
    assert!(binding.open(&keys, &list).is_err());
    let login = binding.seal(&keys, &Login::of(&serde_json::json!({}))?)?;
    assert!(binding.open_part(&keys, "list", &login).is_err());
    let moved = LoginBinding::new(connected_account, owner, &vault("https://evil.example.com"));
    assert!(moved.open_part(&keys, "list", &list).is_err());
    Ok(())
}
