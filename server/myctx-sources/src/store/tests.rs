use myctx_db::Keys;
use myctx_plugin_imap::ImapCredentials;
use myctx_plugin_paperless::format_paperless_external_key;
use myctx_sealing::DatabaseKey;
use myctx_types::{SourceUuid, UserId};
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
fn paperless_triage_table_defines_both_source_bound_check_patterns() {
    let sql = include_str!("../../../../database/sql/tables/14_sources.sql");
    assert!(sql.contains("kind context.source_kind"));
    assert!(sql.contains("chk_ingest_triage_external_key"));
    assert!(sql.contains("^email:[0-9a-f]{32}:[0-9a-f]{24}$"));
    assert!(sql.contains("^paperless:[0-9a-f]{32}:[0-9]{1,12}$"));
    assert!(sql.contains("replace(source_id::text, '-', '')"));
}

#[test]
fn a_login_opens_only_for_its_source_owner_and_server() -> anyhow::Result<()> {
    let keys = Keys::from(DatabaseKey::new(&[7; 32])?);
    let imap = |host: &str| {
        SourceConfig::from_kind_and_json(
            SourceKind::Imap,
            serde_json::json!({ "host": host, "port": 993, "tls_mode": "implicit" }),
        )
    };
    let (source, owner) = (SourceUuid::now_v7(), UserId::from_non_nil(Uuid::now_v7())?);
    let binding = LoginBinding::new(source, owner, &imap("imap.example.com")?);
    let login = binding.seal(
        &keys,
        &ImapCredentials {
            username: "alice@example.com".to_string(),
            password: "app-password".to_string(),
        },
    )?;
    let open = |source, owner, config: &SourceConfig| {
        LoginBinding::new(source, owner, config).open::<ImapCredentials>(&keys, &login)
    };
    let opened = open(source, owner, &imap("IMAP.example.com ")?)?;
    assert_eq!(opened.password, "app-password");
    assert!(open(SourceUuid::now_v7(), owner, &imap("imap.example.com")?).is_err());
    assert!(
        open(
            source,
            UserId::from_non_nil(Uuid::now_v7())?,
            &imap("imap.example.com")?
        )
        .is_err()
    );
    assert!(open(source, owner, &imap("evil.example.com")?).is_err());
    let paperless = SourceConfig::from_kind_and_json(
        SourceKind::Paperless,
        serde_json::json!({ "base_url": "https://imap.example.com" }),
    )?;
    assert!(open(source, owner, &paperless).is_err());
    assert!(
        binding
            .open::<ImapCredentials>(&Keys::default(), &login)
            .is_err()
    );
    Ok(())
}
