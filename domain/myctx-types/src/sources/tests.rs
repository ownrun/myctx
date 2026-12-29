use super::*;
use crate::error::ValidationError;
use crate::macros::assert_enum_roundtrip;

#[test]
fn source_enums_roundtrip_and_reject_unknown() -> anyhow::Result<()> {
    assert_enum_roundtrip(SourceKind::VARIANTS)?;
    assert_eq!(SourceKind::default(), SourceKind::Imap);
    assert!("dropbox".parse::<SourceKind>().is_err());

    assert_enum_roundtrip(ImapTlsMode::VARIANTS)?;
    assert_eq!(ImapTlsMode::default(), ImapTlsMode::Implicit);
    assert!("plaintext".parse::<ImapTlsMode>().is_err());

    assert_enum_roundtrip(SyncMode::VARIANTS)?;
    assert_eq!(SyncMode::default(), SyncMode::Auto);
    assert!("hourly".parse::<SyncMode>().is_err());

    assert_enum_roundtrip(EmailImportStatus::VARIANTS)?;
    assert!("pending".parse::<EmailImportStatus>().is_err());

    assert_enum_roundtrip(SourceStatusFilter::VARIANTS)?;
    assert_eq!(SourceStatusFilter::All.into_status(), None);
    assert_eq!(
        SourceStatusFilter::New.into_status(),
        Some(EmailImportStatus::New)
    );
    assert_eq!(
        SourceStatusFilter::Dismissed.into_status(),
        Some(EmailImportStatus::Dismissed)
    );

    assert_enum_roundtrip(ImportEmailStatus::VARIANTS)?;
    assert!("deleted".parse::<ImportEmailStatus>().is_err());
    Ok(())
}

#[test]
fn imap_folder_source_name_and_source_prefix_cover_all_variants() -> Result<(), ValidationError> {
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
        SyncPart::try_new("INBOX").map(SyncPart::into_inner),
        Ok("INBOX".to_owned())
    );
    assert_eq!(SyncPart::try_new(" "), Err(SyncPartError::Empty));

    let src = SourceName::try_new("  Personal Gmail  ")?;
    assert_eq!(src.as_str(), "Personal Gmail");
    assert_eq!(SourceName::try_new("  "), Err(SourceNameError::Empty));
    assert_eq!(
        SourceName::try_new("s".repeat(SourceName::MAX_CHARS + 1)),
        Err(SourceNameError::TooLong {
            max: SourceName::MAX_CHARS,
            actual: SourceName::MAX_CHARS + 1
        })
    );
    assert_eq!(
        SourceName::try_new("bad\tname"),
        Err(SourceNameError::ControlCharacters)
    );
    assert!(SourceName::try_optional(None)?.is_none());

    let prefix = SourcePrefix::from_email_external_key("email:0194F0A01111:42")
        .ok_or(SourcePrefixError::InvalidFormat)?;
    assert_eq!(prefix, "0194f0a01111");
    assert_eq!(prefix.email_external_key_prefix(), "email:0194f0a01111:");
    assert_eq!(
        SourcePrefix::try_new("xyz"),
        Err(SourcePrefixError::InvalidFormat)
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
