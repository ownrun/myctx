use anyhow::Context as _;
use jiff::Timestamp;
use myctx_sources::store::{
    ImapSourceConfig, ImapTlsMode, PaperlessSourceConfig, SourceConfig, SourceKind, SourceRecord,
    SyncMode, parse_sender_rules_lines,
};
use myctx_types::{ImapFolder, SourceName, SourceUuid, UserId};
use uuid::Uuid;

use super::*;

#[test]
fn source_view_serializes_expected_fields_without_credentials() -> anyhow::Result<()> {
    let owner_user_id = UserId::from_non_nil(Uuid::now_v7())?;
    let src = SourceRecord {
        id: SourceUuid::now_v7(),
        owner_user_id,
        aad_owner: owner_user_id.to_string(),
        kind: SourceKind::Imap,
        name: SourceName::try_new("Personal Gmail")?,
        config: SourceConfig::Imap(ImapSourceConfig {
            host: "imap.gmail.com".to_string(),
            port: 993,
            tls_mode: ImapTlsMode::Implicit,
            folders: vec![ImapFolder::try_new("INBOX")?],
            default_tags: vec!["email".to_string(), "personal".to_string()],
            sender_rules: parse_sender_rules_lines("school-portal.example=school")?,
            only_matching_rules: false,
            save_attachments: true,
            max_initial_messages: 50,
            poll_interval: std::time::Duration::from_secs(300),
            sync_mode: SyncMode::Manual,
        }),
        credentials_enc: b"ciphertext".to_vec(),
        credentials_nonce: b"123456789012".to_vec(),
        key_version: myctx_sources::crypto::CredentialKeyVersion::V1Legacy,
        enabled: true,
        last_sync_at: Some(Timestamp::now()),
        last_success_at: Some(Timestamp::now()),
        next_sync_at: Some(Timestamp::now()),
        last_sync_count: 3,
        consecutive_errors: 0,
        last_error: None,
        created_at: Timestamp::now(),
        updated_at: Timestamp::now(),
    };
    let view = source_view(&src, "alice@gmail.com".to_string());
    let json = serde_json::to_value(&view)?;
    assert_eq!(json["name"], "Personal Gmail");
    assert_eq!(json["host"], "imap.gmail.com");
    assert_eq!(json["port"], 993);
    assert_eq!(json["tls_mode"], "implicit");
    assert_eq!(json["username"], "alice@gmail.com");
    assert_eq!(json["folders"], serde_json::json!(["INBOX"]));
    assert_eq!(
        json["default_tags"],
        serde_json::json!(["email", "personal"])
    );
    assert_eq!(json["sender_rules_text"], "school-portal.example=school");
    assert_eq!(json["only_matching_rules"], false);
    assert_eq!(json["save_attachments"], true);
    assert_eq!(json["max_initial_messages"], 50);
    assert_eq!(json["poll_interval_secs"], 300);
    assert_eq!(json["sync_mode"], "manual");
    assert_eq!(json["enabled"], true);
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
    assert!(json.get("password").is_none());
    assert!(json.get("credentials_enc").is_none());
    Ok(())
}

#[test]
fn paperless_source_view_hides_credentials() -> anyhow::Result<()> {
    let src_id = SourceUuid::now_v7();
    let owner_user_id = UserId::from_non_nil(Uuid::now_v7())?;
    let pl_src = SourceRecord {
        id: src_id,
        owner_user_id,
        aad_owner: owner_user_id.to_string(),
        kind: SourceKind::Paperless,
        name: SourceName::try_new("Home Paperless")?,
        config: SourceConfig::Paperless(PaperlessSourceConfig {
            base_url: "https://paperless.example.com".to_string(),
            default_tags: vec!["paperless".to_string(), "docs".to_string()],
            include_tags: vec!["taxes".to_string()],
            save_pdf: true,
            sync_mode: SyncMode::Manual,
        }),
        credentials_enc: b"ciphertext".to_vec(),
        credentials_nonce: b"123456789012".to_vec(),
        key_version: myctx_sources::crypto::CredentialKeyVersion::V2EndpointBound,
        enabled: true,
        last_sync_at: None,
        last_success_at: None,
        next_sync_at: None,
        last_sync_count: 0,
        consecutive_errors: 0,
        last_error: None,
        created_at: Timestamp::now(),
        updated_at: Timestamp::now(),
    };
    let view = source_view(&pl_src, String::new());
    let view_json = serde_json::to_value(&view)?;
    assert_eq!(view_json["kind"], "paperless");
    assert_eq!(view_json["base_url"], "https://paperless.example.com");
    assert_eq!(view_json["include_tags"], serde_json::json!(["taxes"]));
    assert_eq!(view_json["save_pdf"], true);
    assert!(view_json.get("api_token").is_none());

    Ok(())
}
