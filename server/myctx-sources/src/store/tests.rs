use jiff::Timestamp;
use myctx_types::{ImapFolder, SourceName, SourceUuid, UserId};
use uuid::Uuid;

use super::types::MAX_TAGS;
use super::*;
use crate::crypto::{
    EndpointBinding, ImapCredentials, PaperlessCredentials, PaperlessEndpointBinding, SourceCipher,
};

#[test]
fn parse_and_format_sender_rules_roundtrip() -> anyhow::Result<()> {
    let input = "\
# School newsletters
school-portal.example=school,kids
@school.edu|field trip=school,trip
teacher@school.edu
";
    let rules = parse_sender_rules_lines(input)?;
    assert_eq!(rules.len(), 3);
    assert_eq!(rules[0].from_contains, "school-portal.example");
    assert_eq!(rules[0].subject_contains, None);
    assert_eq!(rules[0].tags, vec!["school", "kids"]);
    assert_eq!(rules[1].from_contains, "@school.edu");
    assert_eq!(rules[1].subject_contains.as_deref(), Some("field trip"));
    assert_eq!(rules[1].tags, vec!["school", "trip"]);
    assert_eq!(rules[2].from_contains, "teacher@school.edu");
    assert!(rules[2].tags.is_empty());

    let mut cfg = ImapSourceConfig {
        host: "IMAP.GMAIL.COM".to_string(),
        port: 993,
        tls_mode: ImapTlsMode::Implicit,
        folders: vec![
            ImapFolder::try_new(" INBOX ")?,
            ImapFolder::try_new("INBOX")?,
        ],
        default_tags: vec!["Personal".to_string()],
        sender_rules: rules,
        only_matching_rules: false,
        save_attachments: true,
        max_initial_messages: 999,
        poll_interval: std::time::Duration::from_secs(10),
        sync_mode: SyncMode::Auto,
    };
    cfg.validate_and_normalize(100)?;
    assert_eq!(cfg.host, "imap.gmail.com");
    assert_eq!(cfg.folders, vec![ImapFolder::try_new("INBOX")?]);
    assert_eq!(cfg.default_tags, vec!["email", "personal"]);
    assert_eq!(cfg.max_initial_messages, 100);
    assert_eq!(cfg.poll_interval, std::time::Duration::from_secs(60));
    assert!(
        cfg.format_rules_lines()
            .contains("school-portal.example=kids,school")
    );
    Ok(())
}

#[test]
fn config_rejects_bad_host_and_empty_matching_rules() {
    let mut bad_host = ImapSourceConfig {
        host: "https://imap.gmail.com".to_string(),
        port: 993,
        tls_mode: ImapTlsMode::Implicit,
        folders: vec![],
        default_tags: vec![],
        sender_rules: vec![],
        only_matching_rules: false,
        save_attachments: true,
        max_initial_messages: 50,
        poll_interval: std::time::Duration::from_secs(300),
        sync_mode: SyncMode::Auto,
    };
    assert!(bad_host.validate_and_normalize(50).is_err());

    let mut bad_only = ImapSourceConfig {
        host: "imap.gmail.com".to_string(),
        port: 993,
        tls_mode: ImapTlsMode::Implicit,
        folders: vec![],
        default_tags: vec![],
        sender_rules: vec![],
        only_matching_rules: true,
        save_attachments: true,
        max_initial_messages: 50,
        poll_interval: std::time::Duration::from_secs(300),
        sync_mode: SyncMode::Auto,
    };
    assert!(bad_only.validate_and_normalize(50).is_err());
}

#[test]
fn config_deduplicates_inbox_case_insensitively_enforces_max_tags_and_folds_unicode()
-> anyhow::Result<()> {
    // 1. INBOX dedup + Cyrillic Unicode lowercasing
    let mut cfg = ImapSourceConfig {
        host: "imap.example.com".to_string(),
        port: 993,
        tls_mode: ImapTlsMode::Implicit,
        folders: vec![
            ImapFolder::try_new("inbox")?,
            ImapFolder::try_new("INBOX")?,
            ImapFolder::try_new("InBoX")?,
            ImapFolder::try_new("Archive")?,
        ],
        default_tags: vec!["Школа".to_string(), "школа".to_string()],
        sender_rules: vec![SenderRule {
            from_contains: "Отправитель".to_string(),
            subject_contains: Some("Расписание".to_string()),
            tags: vec!["Учёба".to_string()],
        }],
        only_matching_rules: false,
        save_attachments: true,
        max_initial_messages: 50,
        poll_interval: std::time::Duration::from_secs(300),
        sync_mode: SyncMode::Auto,
    };
    cfg.validate_and_normalize(50)?;
    assert_eq!(
        cfg.folders,
        vec![
            ImapFolder::try_new("INBOX")?,
            ImapFolder::try_new("Archive")?
        ]
    );
    assert_eq!(cfg.default_tags, vec!["email", "школа"]);
    assert_eq!(cfg.sender_rules[0].from_contains, "отправитель");
    assert_eq!(
        cfg.sender_rules[0].subject_contains.as_deref(),
        Some("расписание")
    );
    assert_eq!(cfg.sender_rules[0].tags, vec!["учёба"]);

    // 2. MAX_TAGS enforced AFTER ensuring "email" is included:
    //    20 distinct non-"email" tags + "email" = 21 -> rejected!
    let mut too_many = cfg.clone();
    too_many.default_tags = (0..MAX_TAGS).map(|i| format!("tag{i}")).collect();
    assert!(too_many.validate_and_normalize(50).is_err());

    //    19 distinct non-"email" tags + "email" = 20 -> accepted!
    let mut exact_max = cfg;
    exact_max.default_tags = (0..(MAX_TAGS - 1)).map(|i| format!("tag{i}")).collect();
    exact_max.validate_and_normalize(50)?;
    assert_eq!(exact_max.default_tags.len(), MAX_TAGS);
    assert!(exact_max.default_tags.contains(&"email".to_string()));
    Ok(())
}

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
fn sync_mode_defaults_to_auto_and_roundtrips_manual_json() -> anyhow::Result<()> {
    // Legacy persisted JSON without `sync_mode` deserializes cleanly as `Auto`
    let legacy: ImapSourceConfig = serde_json::from_value(serde_json::json!({
        "host": "imap.gmail.com"
    }))?;
    assert_eq!(legacy.sync_mode, SyncMode::Auto);

    // Explicit `manual` round-trips cleanly
    let manual_json = serde_json::json!({
        "host": "mail.example.net",
        "sync_mode": "manual"
    });
    let manual: ImapSourceConfig = serde_json::from_value(manual_json)?;
    assert_eq!(manual.sync_mode, SyncMode::Manual);
    assert_eq!(
        serde_json::to_value(&manual)?["sync_mode"],
        serde_json::json!("manual")
    );

    assert_eq!("manual".parse::<SyncMode>()?, SyncMode::Manual);
    assert_eq!("AUTO".parse::<SyncMode>()?, SyncMode::Auto);
    assert!("hourly".parse::<SyncMode>().is_err());
    Ok(())
}

#[test]
fn validate_email_external_key_enforces_exact_source_bound_hash_format() {
    let src_a = SourceUuid::now_v7();
    let src_b = SourceUuid::now_v7();
    let valid = format!(
        "email:{}:0123456789abcdef01234567",
        src_a.as_uuid().simple()
    );
    assert_eq!(valid.len(), EMAIL_EXTERNAL_KEY_LEN);
    assert!(validate_email_external_key(src_a, &valid).is_ok());

    // Cross-source UUID rejected
    assert!(validate_email_external_key(src_b, &valid).is_err());

    // Uppercase hex, wrong length, whitespace, control chars, raw subject rejected
    let bad_cases = [
        format!(
            "email:{}:0123456789ABCDEF01234567",
            src_a.as_uuid().simple()
        ),
        format!("email:{}:0123456789abcdef0123456", src_a.as_uuid().simple()),
        format!(
            "email:{}:0123456789abcdef012345678",
            src_a.as_uuid().simple()
        ),
        format!(
            " email:{}:0123456789abcdef01234567",
            src_a.as_uuid().simple()
        ),
        format!(
            "email:{}:0123456789abcdef01234567\n",
            src_a.as_uuid().simple()
        ),
        format!(
            "email:{}:0123456789abcdef0123456g",
            src_a.as_uuid().simple()
        ),
        "Subject: Bank Statement".to_string(),
        String::new(),
    ];
    bad_cases.into_iter().for_each(|bad| {
        assert!(
            validate_email_external_key(src_a, &bad).is_err(),
            "expected invalid key {bad:?} to be rejected"
        );
    });
}

#[test]
fn validate_paperless_external_key_and_config_roundtrip() -> anyhow::Result<()> {
    let src_a = SourceUuid::now_v7();
    let src_b = SourceUuid::now_v7();
    let doc_418 = myctx_types::PaperlessDocId::try_new(418)?;
    let valid = format_paperless_external_key(src_a, doc_418);
    assert_eq!(valid, format!("paperless:{}:418", src_a.as_uuid().simple()));
    assert_eq!(validate_paperless_external_key(src_a, &valid)?, doc_418);
    assert!(validate_triage_external_key(src_a, &valid).is_ok());

    // Cross-source UUID rejected
    assert!(validate_paperless_external_key(src_b, &valid).is_err());

    // Leading zero, doc_id 0, >12 digits, non-digits rejected
    [
        format!("paperless:{}:0", src_a.as_uuid().simple()),
        format!("paperless:{}:0418", src_a.as_uuid().simple()),
        format!("paperless:{}:1234567890123", src_a.as_uuid().simple()),
        format!("paperless:{}:418abc", src_a.as_uuid().simple()),
        format!("paperless:{}:", src_a.as_uuid().simple()),
    ]
    .into_iter()
    .for_each(|bad| {
        assert!(
            validate_paperless_external_key(src_a, &bad).is_err(),
            "expected invalid paperless key {bad:?} to be rejected"
        );
    });

    // PaperlessSourceConfig validation & JSON roundtrip
    let mut cfg = PaperlessSourceConfig {
        base_url: "https://paperless.example.com///".to_string(),
        default_tags: vec!["Taxes".to_string()],
        include_tags: vec!["Important".to_string(), "important".to_string()],
        save_pdf: true,
        sync_mode: SyncMode::Manual,
    };
    cfg.validate_and_normalize()?;
    assert_eq!(cfg.base_url, "https://paperless.example.com");
    assert_eq!(cfg.default_tags, vec!["paperless", "taxes"]);
    assert_eq!(cfg.include_tags, vec!["important"]);

    let wrapped = SourceConfig::Paperless(cfg.clone());
    let val = wrapped.to_json_value()?;
    assert_eq!(val["base_url"], "https://paperless.example.com");
    let parsed = SourceConfig::from_kind_and_json(SourceKind::Paperless, val)?;
    assert_eq!(parsed, wrapped);
    Ok(())
}

#[test]
fn paperless_triage_migration_sql_defines_both_source_bound_check_patterns() {
    let sql = include_str!("../../../../postgres/migrations/20261218000002_myctx.up.sql");
    assert!(sql.contains("chk_ingest_sources_kind"));
    assert!(sql.contains("CHECK (kind IN ('imap', 'paperless'))"));
    assert!(sql.contains("chk_ingest_triage_external_key"));
    assert!(sql.contains("^email:[0-9a-f]{32}:[0-9a-f]{24}$"));
    assert!(sql.contains("^paperless:[0-9a-f]{32}:[0-9]{1,12}$"));
    assert!(sql.contains("replace(source_id::text, '-', '')"));
}

#[test]
fn source_record_endpoint_bindings_preserve_legacy_and_uuid_aad_owner() -> anyhow::Result<()> {
    let cipher = SourceCipher::new(&[0x42u8; 32])?;
    let owner_user_id = UserId::from_non_nil(Uuid::now_v7())?;
    let now = Timestamp::now();

    // 1. Legacy pre-migration IMAP row: owner_user_id is UUIDv7, aad_owner is legacy slug "alice".
    let legacy_id = SourceUuid::now_v7();
    let imap_cfg = ImapSourceConfig {
        host: "imap.example.com".to_string(),
        port: 993,
        tls_mode: ImapTlsMode::Implicit,
        folders: vec![ImapFolder::try_new("INBOX")?],
        default_tags: vec!["email".to_string()],
        sender_rules: Vec::new(),
        only_matching_rules: false,
        save_attachments: true,
        max_initial_messages: 50,
        poll_interval: std::time::Duration::from_secs(300),
        sync_mode: SyncMode::Auto,
    };
    let creds = ImapCredentials {
        username: "alice@example.com".to_string(),
        password: "legacy-app-password".to_string(),
    };
    let enc_legacy = cipher.encrypt_for_endpoint(
        &EndpointBinding {
            owner_role: "alice",
            source_id: legacy_id,
            host: &imap_cfg.host,
            port: imap_cfg.port,
            tls_mode: imap_cfg.tls_mode,
        },
        &creds,
    )?;
    let legacy_rec = SourceRecord {
        id: legacy_id,
        owner_user_id,
        aad_owner: "alice".to_string(),
        name: SourceName::try_new("Legacy Mailbox")?,
        kind: SourceKind::Imap,
        config: SourceConfig::Imap(imap_cfg),
        credentials_enc: enc_legacy.ciphertext,
        credentials_nonce: enc_legacy.nonce.to_vec(),
        key_version: enc_legacy.key_version,
        enabled: true,
        last_sync_at: None,
        last_success_at: None,
        next_sync_at: None,
        last_sync_count: 0,
        consecutive_errors: 0,
        last_error: None,
        created_at: now,
        updated_at: now,
    };
    let legacy_binding = legacy_rec
        .endpoint_binding()
        .ok_or_else(|| anyhow::anyhow!("missing IMAP binding"))?;
    assert_eq!(legacy_binding.owner_role, "alice");
    let dec_legacy = cipher.decrypt_for_endpoint(
        &legacy_binding,
        legacy_rec.key_version,
        &legacy_rec.credentials_enc,
        &legacy_rec.credentials_nonce,
    )?;
    assert_eq!(dec_legacy.password, "legacy-app-password");

    // 2. Newly created Paperless row: aad_owner = owner_user_id.to_string().
    let new_id = SourceUuid::now_v7();
    let uuid_aad = owner_user_id.to_string();
    let pl_cfg = PaperlessSourceConfig {
        base_url: "https://paperless.example.com".to_string(),
        default_tags: vec!["paperless".to_string()],
        include_tags: Vec::new(),
        save_pdf: true,
        sync_mode: SyncMode::Manual,
    };
    let pl_creds = PaperlessCredentials {
        api_token: "plx-token-uuid".to_string(),
    };
    let enc_pl = cipher.encrypt_paperless_for_endpoint(
        &PaperlessEndpointBinding {
            owner_role: uuid_aad.as_str(),
            source_id: new_id,
            base_url: &pl_cfg.base_url,
        },
        &pl_creds,
    )?;
    let pl_rec = SourceRecord {
        id: new_id,
        owner_user_id,
        aad_owner: uuid_aad.clone(),
        name: SourceName::try_new("Home Paperless")?,
        kind: SourceKind::Paperless,
        config: SourceConfig::Paperless(pl_cfg),
        credentials_enc: enc_pl.ciphertext,
        credentials_nonce: enc_pl.nonce.to_vec(),
        key_version: enc_pl.key_version,
        enabled: true,
        last_sync_at: None,
        last_success_at: None,
        next_sync_at: None,
        last_sync_count: 0,
        consecutive_errors: 0,
        last_error: None,
        created_at: now,
        updated_at: now,
    };
    let pl_binding = pl_rec
        .paperless_endpoint_binding()
        .ok_or_else(|| anyhow::anyhow!("missing Paperless binding"))?;
    assert_eq!(pl_binding.owner_role, uuid_aad);
    let dec_pl = cipher.decrypt_paperless_for_endpoint(
        &pl_binding,
        pl_rec.key_version,
        &pl_rec.credentials_enc,
        &pl_rec.credentials_nonce,
    )?;
    assert_eq!(dec_pl.api_token, "plx-token-uuid");

    // 3. Reassigning owner_user_id (e.g. `users merge`) while preserving aad_owner keeps
    // both IMAP and Paperless credentials decryptable, while changing aad_owner fails closed.
    let mut merged_imap = legacy_rec.clone();
    merged_imap.owner_user_id = UserId::from_non_nil(Uuid::now_v7())?;
    merged_imap.verify_credentials_decryptable(&cipher)?;
    let mut tampered_imap = merged_imap;
    tampered_imap.aad_owner = tampered_imap.owner_user_id.to_string();
    assert!(
        tampered_imap
            .verify_credentials_decryptable(&cipher)
            .is_err()
    );

    let mut merged_pl = pl_rec.clone();
    merged_pl.owner_user_id = UserId::from_non_nil(Uuid::now_v7())?;
    merged_pl.verify_credentials_decryptable(&cipher)?;
    let mut tampered_pl = merged_pl;
    tampered_pl.aad_owner = tampered_pl.owner_user_id.to_string();
    assert!(tampered_pl.verify_credentials_decryptable(&cipher).is_err());
    Ok(())
}
