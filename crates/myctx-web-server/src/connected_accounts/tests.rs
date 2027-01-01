use anyhow::Context as _;
use jiff::Timestamp;
use myctx_sealing::SealedValue;
use myctx_types::{AccountAccess, ConnectedAccountName, ConnectedAccountUuid};
use uuid::Uuid;

use super::*;
use crate::test_support::test_connections;

fn sealed_login() -> anyhow::Result<SealedValue> {
    Ok(SealedValue::try_new([&[2][..], &[0; 48]].concat())?)
}

#[tokio::test]
async fn connected_account_view_serializes_expected_fields_without_credentials()
-> anyhow::Result<()> {
    let owner_user_id = UserId::from_non_nil(Uuid::now_v7())?;
    let src = ConnectedAccountRecord {
        id: ConnectedAccountUuid::now_v7(),
        owner_user_id,
        kind: ConnectorKind::Imap,
        name: ConnectedAccountName::try_new("Personal Gmail")?,
        settings: test_connections()?.check_settings(
            ConnectorKind::Imap,
            serde_json::json!({
                "host": "imap.gmail.com",
                "folders": ["INBOX"],
                "default_tags": ["email", "personal"],
                "sender_rules": [{ "from_contains": "school-portal.example", "tags": ["school"] }],
                "sync_mode": "manual",
            }),
        )?,
        login: sealed_login()?.into(),
        enabled: true,
        assistant_access: AccountAccess::Ask,
        changes_explained: true,
        last_sync_at: Some(Timestamp::now()),
        last_success_at: Some(Timestamp::now()),
        next_sync_at: Some(Timestamp::now()),
        last_sync_count: 3,
        consecutive_errors: 0,
        last_error: None,
        created_at: Timestamp::now(),
        updated_at: Timestamp::now(),
    };
    let view = connected_account_view(&src, Some("alice@gmail.com".to_string()), &[])?;
    let json = serde_json::to_value(&view)?;
    assert_eq!(json["name"], "Personal Gmail");
    assert_eq!(json["username"], "alice@gmail.com");
    let mail = &json["settings"]["imap"];
    assert_eq!(mail["host"], "imap.gmail.com");
    assert_eq!(mail["port"], 993);
    assert_eq!(mail["tls_mode"], "implicit");
    assert_eq!(mail["folders"], serde_json::json!(["INBOX"]));
    assert_eq!(
        mail["default_tags"],
        serde_json::json!(["email", "personal"])
    );
    assert_eq!(
        mail["sender_rules"],
        serde_json::json!([{ "from_contains": "school-portal.example", "tags": ["school"] }])
    );
    assert_eq!(mail["only_matching_rules"], false);
    assert_eq!(mail["save_attachments"], true);
    assert_eq!(mail["max_initial_messages"], 50);
    assert_eq!(mail["poll_interval_secs"], 300);
    assert_eq!(mail["sync_mode"], "manual");
    assert_eq!(json["enabled"], true);
    assert_eq!(json["assistant_access"], "ask");
    assert_eq!(json["last_sync_count"], 3);
    assert_eq!(json["consecutive_errors"], 0);
    assert!(
        json["last_sync_at"]
            .as_str()
            .context("last_sync_at should be string")?
            .ends_with('Z')
    );
    assert!(
        json["last_success_at"]
            .as_str()
            .context("last_success_at should be string")?
            .ends_with('Z')
    );
    assert!(
        json["next_sync_at"]
            .as_str()
            .context("next_sync_at should be string")?
            .ends_with('Z')
    );
    let sent = json.to_string();
    assert!(
        !sent.contains("password") && !sent.contains("login"),
        "{sent}"
    );
    Ok(())
}

#[tokio::test]
async fn paperless_connected_account_view_hides_credentials() -> anyhow::Result<()> {
    let src_id = ConnectedAccountUuid::now_v7();
    let owner_user_id = UserId::from_non_nil(Uuid::now_v7())?;
    let pl_src = ConnectedAccountRecord {
        id: src_id,
        owner_user_id,
        kind: ConnectorKind::Paperless,
        name: ConnectedAccountName::try_new("Home Paperless")?,
        settings: test_connections()?.check_settings(
            ConnectorKind::Paperless,
            serde_json::json!({
                "base_url": "https://paperless.example.com",
                "default_tags": ["docs"],
                "include_tags": ["taxes"],
                "save_pdf": true,
            }),
        )?,
        login: sealed_login()?.into(),
        enabled: true,
        assistant_access: AccountAccess::Ask,
        changes_explained: true,
        last_sync_at: None,
        last_success_at: None,
        next_sync_at: None,
        last_sync_count: 0,
        consecutive_errors: 0,
        last_error: None,
        created_at: Timestamp::now(),
        updated_at: Timestamp::now(),
    };
    let view = connected_account_view(&pl_src, None, &[])?;
    let view_json = serde_json::to_value(&view)?;
    let server = &view_json["settings"]["paperless"];
    assert_eq!(server["base_url"], "https://paperless.example.com");
    assert_eq!(server["include_tags"], serde_json::json!(["taxes"]));
    assert_eq!(server["save_pdf"], true);
    let sent = view_json.to_string();
    assert!(
        !sent.contains("api_token") && !sent.contains("login"),
        "{sent}"
    );

    Ok(())
}
