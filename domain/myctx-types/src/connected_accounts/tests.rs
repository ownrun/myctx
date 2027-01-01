use std::time::Duration;

use rstest::rstest;

use super::*;
use crate::error::ValidationError;
use crate::macros::assert_enum_roundtrip;

/// Saved logins open only with these texts.
#[test]
fn an_endpoint_starts_with_the_kind_of_its_connector() {
    let texts = ConnectorKind::VARIANTS
        .iter()
        .map(|kind| ConnectedAccountEndpoint::of(*kind, "https://example.com").to_string());
    assert_eq!(
        texts.collect::<Vec<_>>(),
        [
            "imap:https://example.com",
            "paperless:https://example.com",
            "bitwarden:https://example.com"
        ]
    );
}

#[test]
fn connected_account_enums_roundtrip_and_reject_unknown() -> anyhow::Result<()> {
    assert_enum_roundtrip(ConnectorKind::VARIANTS)?;
    assert_eq!(ConnectorKind::default(), ConnectorKind::Imap);
    assert!("dropbox".parse::<ConnectorKind>().is_err());

    assert_enum_roundtrip(AccountAccess::VARIANTS)?;
    assert!("Allow".parse::<AccountAccess>().is_err());
    // The names of all logins say a lot about a person.
    assert_eq!(
        ConnectorKind::VARIANTS
            .iter()
            .map(|kind| AccountAccess::default_of(*kind))
            .collect::<Vec<_>>(),
        [
            AccountAccess::Allow,
            AccountAccess::Allow,
            AccountAccess::Ask
        ]
    );

    assert_enum_roundtrip(ImapTlsMode::VARIANTS)?;
    assert_eq!(ImapTlsMode::default(), ImapTlsMode::Implicit);
    assert!("plaintext".parse::<ImapTlsMode>().is_err());

    assert_enum_roundtrip(SyncMode::VARIANTS)?;
    assert_eq!(SyncMode::default(), SyncMode::Auto);
    assert!("hourly".parse::<SyncMode>().is_err());

    assert_enum_roundtrip(EmailImportStatus::VARIANTS)?;
    assert!("pending".parse::<EmailImportStatus>().is_err());

    assert_enum_roundtrip(ConnectedAccountStatusFilter::VARIANTS)?;
    assert_eq!(ConnectedAccountStatusFilter::All.into_status(), None);
    assert_eq!(
        ConnectedAccountStatusFilter::New.into_status(),
        Some(EmailImportStatus::New)
    );
    assert_eq!(
        ConnectedAccountStatusFilter::Dismissed.into_status(),
        Some(EmailImportStatus::Dismissed)
    );

    assert_enum_roundtrip(ImportEmailStatus::VARIANTS)?;
    assert!("deleted".parse::<ImportEmailStatus>().is_err());
    Ok(())
}

#[test]
fn imap_folder_connected_account_name_and_connected_account_prefix_cover_all_variants()
-> Result<(), ValidationError> {
    assert_eq!(ImapFolder::try_new("  inbox  ")?.as_str(), "INBOX");
    assert_eq!(ImapFolder::parse_or_inbox("  ")?.as_str(), "INBOX");
    assert_eq!(
        ImapFolder::try_new("  [Gmail]/All Mail ")?.as_str(),
        "[Gmail]/All Mail"
    );
    assert_eq!(ImapFolder::try_new("   "), Err(ImapFolderError::Empty));
    assert_eq!(
        ImapFolder::try_new("f".repeat(ImapFolder::MAX_CHARS + 1)),
        Err(ImapFolderError::TooLong {
            max: ImapFolder::MAX_CHARS,
            actual: ImapFolder::MAX_CHARS + 1
        })
    );
    assert_eq!(
        ImapFolder::try_new("INBOX\r\nLOGOUT"),
        Err(ImapFolderError::ControlCharacters)
    );
    assert_eq!(
        ImapFolder::try_optional(Some(" inbox "))?
            .as_ref()
            .map(ImapFolder::as_str),
        Some("INBOX")
    );
    assert!(ImapFolder::try_optional(Some("a\nb")).is_err());
    assert!(ImapFolder::try_optional(Some("  "))?.is_none());

    // Every name of a folder fits, and it stays as it is.
    assert_eq!(
        ImapFolder::try_new("[Gmail]/All Mail")?.as_part(),
        SyncPart::try_new("[Gmail]/All Mail")
    );
    assert_eq!(SyncPart::try_new(" "), Err(SyncPartError::Empty));

    let src = ConnectedAccountName::try_new("  Personal Gmail  ")?;
    assert_eq!(src.as_str(), "Personal Gmail");
    assert_eq!(
        ConnectedAccountName::try_new("  "),
        Err(ConnectedAccountNameError::Empty)
    );
    assert_eq!(
        ConnectedAccountName::try_new("s".repeat(ConnectedAccountName::MAX_CHARS + 1)),
        Err(ConnectedAccountNameError::TooLong {
            max: ConnectedAccountName::MAX_CHARS,
            actual: ConnectedAccountName::MAX_CHARS + 1
        })
    );
    assert_eq!(
        ConnectedAccountName::try_new("bad\tname"),
        Err(ConnectedAccountNameError::ControlCharacters)
    );
    assert!(ConnectedAccountName::try_optional(None)?.is_none());

    let prefix = ConnectedAccountPrefix::from_email_external_key("email:0194F0A01111:42")
        .ok_or(ConnectedAccountPrefixError::InvalidFormat)?;
    assert_eq!(prefix, "0194f0a01111");
    assert_eq!(prefix.email_external_key_prefix(), "email:0194f0a01111:");
    assert_eq!(
        ConnectedAccountPrefix::try_new("xyz"),
        Err(ConnectedAccountPrefixError::InvalidFormat)
    );
    Ok(())
}

#[test]
fn imap_uid_and_uidvalidity_validate_boundaries_serde_and_distinctness() -> anyhow::Result<()> {
    assert_eq!(ImapUid::new(0), None);
    assert_eq!(ImapUid::try_new(0), Err(ImapUidError::Zero));
    assert_eq!(ImapUid::try_from(0u32), Err(ImapUidError::Zero));
    assert_eq!(ImapUid::try_from(0i64), Err(ImapUidError::Zero));
    assert_eq!(
        ImapUid::try_from(-1i64),
        Err(ImapUidError::OutOfRange { actual: -1 })
    );
    assert_eq!(
        ImapUid::try_from(i64::from(u32::MAX) + 1),
        Err(ImapUidError::OutOfRange {
            actual: i64::from(u32::MAX) + 1
        })
    );
    assert_eq!("0".parse::<ImapUid>(), Err(ImapUidError::Zero));
    assert_eq!("".parse::<ImapUid>(), Err(ImapUidError::InvalidFormat));
    assert_eq!("+1".parse::<ImapUid>(), Err(ImapUidError::InvalidFormat));
    assert_eq!(" 1 ".parse::<ImapUid>(), Err(ImapUidError::InvalidFormat));
    assert_eq!(
        "4294967296".parse::<ImapUid>(),
        Err(ImapUidError::InvalidFormat)
    );

    let uid_min = ImapUid::try_new(1)?;
    let uid_max = ImapUid::try_new(u32::MAX)?;
    assert_eq!(uid_min.get(), 1);
    assert_eq!(uid_min.as_u32(), 1);
    assert_eq!(uid_min.into_inner(), 1);
    assert_eq!(u32::from(uid_min), 1);
    assert_eq!(i64::from(uid_min), 1);
    assert_eq!(uid_min.to_string(), "1");
    assert_eq!("1".parse::<ImapUid>(), Ok(uid_min));
    assert_eq!(ImapUid::try_from(i64::from(u32::MAX)), Ok(uid_max));
    assert!(uid_min < uid_max);

    let json = serde_json::to_string(&uid_min)?;
    assert_eq!(json, "1");
    assert_eq!(serde_json::from_str::<ImapUid>(&json)?, uid_min);
    assert!(serde_json::from_str::<ImapUid>("0").is_err());
    assert!(serde_json::from_str::<ImapUid>("-1").is_err());
    assert!(serde_json::from_str::<ImapUid>("4294967296").is_err());

    assert_eq!(ImapUidValidity::new(0), None);
    assert_eq!(ImapUidValidity::try_new(0), Err(ImapUidValidityError::Zero));
    assert_eq!(
        ImapUidValidity::try_from(-5i64),
        Err(ImapUidValidityError::OutOfRange { actual: -5 })
    );
    let validity = ImapUidValidity::try_new(9001)?;
    assert_eq!(validity.get(), 9001);
    assert_eq!(validity.to_string(), "9001");
    assert_eq!("9001".parse::<ImapUidValidity>(), Ok(validity));
    let validity_json = serde_json::to_string(&validity)?;
    assert_eq!(validity_json, "9001");
    assert_eq!(
        serde_json::from_str::<ImapUidValidity>(&validity_json)?,
        validity
    );
    assert!(serde_json::from_str::<ImapUidValidity>("0").is_err());

    assert_ne!(
        std::any::TypeId::of::<ImapUid>(),
        std::any::TypeId::of::<ImapUidValidity>()
    );
    fn accept_imap_pair(uid: ImapUid, validity: ImapUidValidity) -> (u32, u32) {
        (uid.get(), validity.get())
    }
    assert_eq!(accept_imap_pair(uid_min, validity), (1, 9001));

    let uid_set: std::collections::HashSet<ImapUid> =
        [uid_min, uid_min, uid_max].into_iter().collect();
    assert_eq!(uid_set.len(), 2);
    let validity_set: std::collections::BTreeSet<ImapUidValidity> =
        [validity, ImapUidValidity::try_new(1)?]
            .into_iter()
            .collect();
    assert_eq!(validity_set.len(), 2);
    Ok(())
}

#[test]
fn paperless_doc_id_validates_boundaries_and_serde() -> anyhow::Result<()> {
    assert_eq!(PaperlessDocId::new(0), None);
    assert_eq!(
        PaperlessDocId::try_new(0),
        Err(PaperlessDocIdError::OutOfRange {
            min: 1,
            max: 999_999_999_999,
            actual: 0,
        })
    );
    assert_eq!(
        PaperlessDocId::try_new(1_000_000_000_000),
        Err(PaperlessDocIdError::OutOfRange {
            min: 1,
            max: 999_999_999_999,
            actual: 1_000_000_000_000,
        })
    );
    assert_eq!(
        PaperlessDocId::try_from(-1i64),
        Err(PaperlessDocIdError::Negative {
            min: 1,
            max: 999_999_999_999,
            actual: -1,
        })
    );
    assert_eq!(
        "0".parse::<PaperlessDocId>(),
        Err(PaperlessDocIdError::OutOfRange {
            min: 1,
            max: 999_999_999_999,
            actual: 0,
        })
    );
    assert_eq!(
        "1000000000000".parse::<PaperlessDocId>(),
        Err(PaperlessDocIdError::OutOfRange {
            min: 1,
            max: 999_999_999_999,
            actual: 1_000_000_000_000,
        })
    );
    assert!(matches!(
        "".parse::<PaperlessDocId>(),
        Err(PaperlessDocIdError::InvalidFormat { .. })
    ));
    assert!(matches!(
        "+42".parse::<PaperlessDocId>(),
        Err(PaperlessDocIdError::InvalidFormat { .. })
    ));

    let min_id = PaperlessDocId::try_new(1)?;
    let max_id = PaperlessDocId::try_new(999_999_999_999)?;
    assert_eq!(min_id.get(), 1);
    assert_eq!(min_id.as_u64(), 1);
    assert_eq!(min_id.into_inner(), 1);
    assert_eq!(u64::from(min_id), 1);
    assert_eq!(i64::from(max_id), 999_999_999_999);
    assert_eq!(PaperlessDocId::try_from(999_999_999_999i64), Ok(max_id));
    assert_eq!(max_id.to_string(), "999999999999");
    assert_eq!("1".parse::<PaperlessDocId>(), Ok(min_id));
    assert_eq!("999999999999".parse::<PaperlessDocId>(), Ok(max_id));
    assert!(min_id < max_id);

    let json = serde_json::to_string(&max_id)?;
    assert_eq!(json, "999999999999");
    assert_eq!(serde_json::from_str::<PaperlessDocId>(&json)?, max_id);
    assert!(serde_json::from_str::<PaperlessDocId>("0").is_err());
    assert!(serde_json::from_str::<PaperlessDocId>("1000000000000").is_err());
    assert!(serde_json::from_str::<PaperlessDocId>("-1").is_err());

    assert_ne!(
        std::any::TypeId::of::<PaperlessDocId>(),
        std::any::TypeId::of::<ImapUid>()
    );
    let set: std::collections::HashSet<PaperlessDocId> = [min_id, max_id].into_iter().collect();
    assert_eq!(set.len(), 2);
    Ok(())
}

/// The database has settings and logins with these names, so a new name needs a migration. A login that did not change
/// must also seal to the same value, so its fields keep their order.
#[test]
fn saved_settings_and_logins_keep_their_names() -> anyhow::Result<()> {
    let mail = serde_json::json!({
        "host": "imap.example.com",
        "port": 143,
        "tls_mode": "starttls",
        "folders": ["INBOX", "School"],
        "default_tags": ["email"],
        "sender_rules": [
            {"from_contains": "school.example", "subject_contains": "trip", "tags": ["school"]},
            {"from_contains": "bank.example", "tags": []}
        ],
        "only_matching_rules": true,
        "save_attachments": false,
        "max_initial_messages": 20,
        "poll_interval_secs": 600,
        "sync_mode": "manual"
    });
    let read: MailSettings = serde_json::from_value(mail.clone())?;
    assert_eq!(serde_json::to_value(read)?, mail);
    let paperless = serde_json::json!({
        "base_url": "https://paperless.example.com",
        "default_tags": ["paperless"],
        "include_tags": ["tax"],
        "save_pdf": true,
        "sync_mode": "manual"
    });
    let read: PaperlessSettings = serde_json::from_value(paperless.clone())?;
    assert_eq!(serde_json::to_value(read)?, paperless);
    let bitwarden = serde_json::json!({"base_url": "https://vault.example.com"});
    let read: BitwardenSettings = serde_json::from_value(bitwarden.clone())?;
    assert_eq!(serde_json::to_value(read)?, bitwarden);

    let login = r#"{"username":"alice@example.com","password":"p"}"#;
    assert_eq!(
        serde_json::to_string(&serde_json::from_str::<MailLogin>(login)?)?,
        login
    );
    // Spaces around a token are not a part of it.
    assert_eq!(
        serde_json::to_string(&serde_json::from_str::<PaperlessLogin>(
            r#"{"api_token":" t\n"}"#
        )?)?,
        r#"{"api_token":"t"}"#
    );
    // Spaces around the two halves of a key are not a part of it.
    let login = r#"{"email":"alice@example.com","client_id":" i ","client_secret":"s\n"}"#;
    assert_eq!(
        serde_json::to_string(&serde_json::from_str::<BitwardenLogin>(login)?)?,
        r#"{"email":"alice@example.com","client_id":"i","client_secret":"s"}"#
    );
    Ok(())
}

/// Older settings do not have all fields. A mailbox from then syncs on its own, and a Paperless server never does.
#[test]
fn older_settings_keep_what_they_meant() -> anyhow::Result<()> {
    let mail: MailSettings = serde_json::from_str(r#"{"host":"imap.example.com"}"#)?;
    assert_eq!(
        mail,
        MailSettings {
            host: "imap.example.com".to_owned(),
            port: 993,
            tls_mode: ImapTlsMode::Implicit,
            folders: vec![ImapFolder::try_new("INBOX")?],
            default_tags: vec!["email".to_owned()],
            sender_rules: Vec::new(),
            only_matching_rules: false,
            save_attachments: true,
            max_initial_messages: 50,
            poll_interval: Duration::from_secs(300),
            sync_mode: SyncMode::Auto,
        }
    );
    let base_url = "https://paperless.example.com".to_owned();
    let paperless: PaperlessSettings =
        serde_json::from_value(serde_json::json!({"base_url": base_url}))?;
    assert_eq!(
        paperless,
        PaperlessSettings {
            base_url,
            default_tags: vec!["paperless".to_owned()],
            include_tags: Vec::new(),
            save_pdf: false,
            sync_mode: SyncMode::Manual,
        }
    );
    Ok(())
}

#[test]
fn a_login_shows_no_secret() {
    let mail = MailLogin {
        username: "alice@example.com".to_owned(),
        password: MailPassword::new("secret-password".into()),
    };
    let shown = format!("{mail:?}");
    assert!(shown.contains("alice@example.com") && !shown.contains("secret-password"));
    let paperless = PaperlessLogin {
        api_token: PaperlessToken::new("secret-token".into()),
    };
    assert!(!format!("{paperless:?}").contains("secret-token"));
    let bitwarden = BitwardenLogin {
        email: "alice@example.com".to_owned(),
        client_id: BitwardenClientId::new("secret-id".into()),
        client_secret: BitwardenClientSecret::new("secret-key".into()),
    };
    let shown = format!("{bitwarden:?}");
    assert!(shown.contains("alice@example.com") && !shown.contains("secret-"));
}

#[rstest]
#[case::plain("Alice.Lee+tax@mail.example.com", true)]
#[case::punycode("alice@xn--mnchen-3ya.example", true)]
#[case::with_a_name("Alice <alice@example.com>", false)]
#[case::two("alice@example.com,bob@example.com", false)]
#[case::two_signs("alice@example.com@evil.example", false)]
#[case::a_new_header("alice@example.com\r\nBcc: bob@example.com", false)]
#[case::a_line_break_at_the_end("alice@example.com\n", false)]
#[case::a_tab("alice@example.com\tbob", false)]
#[case::hidden("alice@exam\u{200b}ple.com", false)]
#[case::looks_like_another("\u{0430}lice@example.com", false)]
#[case::quoted("\"alice\"@example.com", false)]
#[case::encoded("=?utf-8?q?bob?=@example.com", false)]
#[case::no_domain("alice@", false)]
#[case::no_name("@example.com", false)]
#[case::only_a_name("alice", false)]
#[case::nothing("", false)]
fn an_address_of_a_mail_is_only_an_address(#[case] text: &str, #[case] allowed: bool) {
    assert_eq!(MailAddress::try_new(text).is_ok(), allowed);
    let long = format!("{}@example.com", "a".repeat(243));
    assert!(MailAddress::try_new(long).is_err());
}

#[rstest]
#[case::any_language(
    " \u{041f}\u{0440}\u{0438}\u{0432}\u{0435}\u{0442}, M\u{fc}ller ",
    Some("\u{041f}\u{0440}\u{0438}\u{0432}\u{0435}\u{0442}, M\u{fc}ller")
)]
#[case::a_new_header("Hello\r\nBcc: bob@example.com", None)]
#[case::one_sign("Hello\nthere", None)]
#[case::turned_around("Hello \u{202e}there", None)]
#[case::encoded("=?utf-8?q?Hello?=", None)]
#[case::encoded_after_noise("=\u{200b}?utf-8?q?Hello?=", None)]
#[case::nothing(" ", None)]
fn a_subject_of_a_mail_is_one_line(#[case] text: &str, #[case] expected: Option<&str>) {
    let subject = MailSubject::try_new(text).ok();
    assert_eq!(subject.as_ref().map(AsRef::as_ref), expected);
}

#[test]
fn no_change_of_a_mail_asks_yet() {
    assert!(MailAction::VARIANTS.iter().all(|one| !one.asks_first()));
}
