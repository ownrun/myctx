use rstest::rstest;

use super::*;
use crate::access::AgentName;
use crate::auth::{DisplayName, OidcSubject, StoredOidcIssuer};
use crate::connected_accounts::{ConnectedAccountName, ImapFolder};
use crate::error::ValidationError;
use crate::macros::assert_enum_roundtrip;
use crate::storage::UploadFilename;

#[test]
fn an_expected_revision_is_at_least_1() -> Result<(), ValidationError> {
    assert_eq!(ExpectedRevision::try_new(1)?.into_inner(), 1);
    [0, -1, i32::MIN].into_iter().for_each(|wrong| {
        assert_eq!(
            ExpectedRevision::try_new(wrong).map_err(|err| err.to_string()),
            Err(format!("`expected_revision` must be >= 1, not {wrong}."))
        );
    });
    Ok(())
}

#[test]
fn content_enums_roundtrip_and_reject_unknown() -> anyhow::Result<()> {
    assert_enum_roundtrip(OriginFilter::VARIANTS)?;
    assert_eq!(
        OriginFilter::parse_case_insensitive(" EMAIL "),
        Some(OriginFilter::Email)
    );
    assert_eq!(
        OriginFilter::parse_case_insensitive("Note"),
        Some(OriginFilter::Note)
    );
    assert_eq!(OriginFilter::parse_case_insensitive("sms"), None);
    assert!("sms".parse::<OriginFilter>().is_err());

    assert_enum_roundtrip(DocumentSortOrder::VARIANTS)?;
    assert_eq!(
        DocumentSortOrder::parse_case_insensitive(" Relevance "),
        Some(DocumentSortOrder::Relevance)
    );
    assert_eq!(DocumentSortOrder::parse_case_insensitive("size"), None);

    assert_enum_roundtrip(DocumentLinkDirection::VARIANTS)?;
    assert_eq!(
        serde_json::from_str::<DocumentLinkDirection>("\" INCOMING \"")?,
        DocumentLinkDirection::Incoming
    );
    assert!(serde_json::from_str::<DocumentLinkDirection>("\"both\"").is_err());

    assert_enum_roundtrip(RelatedDocumentKind::VARIANTS)?;
    assert!("mention".parse::<RelatedDocumentKind>().is_err());

    assert_enum_roundtrip(ArchivedFilter::VARIANTS)?;
    assert!("true".parse::<ArchivedFilter>().is_err());

    assert_enum_roundtrip(RecordKind::VARIANTS)?;
    assert!("field".parse::<RecordKind>().is_err());

    assert_enum_roundtrip(CallAction::VARIANTS)?;
    assert!("purge".parse::<CallAction>().is_err());

    assert_enum_roundtrip(TextOf::VARIANTS)?;
    assert!("body".parse::<TextOf>().is_err());

    assert_enum_roundtrip(RecordLevel::VARIANTS)?;
    assert!("write".parse::<RecordLevel>().is_err());
    assert!(RecordLevel::Find < RecordLevel::Read && RecordLevel::Read < RecordLevel::Edit);
    Ok(())
}

#[test]
fn a_prefix_has_no_empty_parts() -> Result<(), RecordPrefixError> {
    [
        ("", ""),
        (" / ", ""),
        ("Travel", "Travel"),
        ("/Travel//2026/", "Travel/2026"),
        (" Travel / Road trip \u{a0}/2026", "Travel/Road trip/2026"),
    ]
    .into_iter()
    .try_for_each(|(raw, expected)| {
        assert_eq!(RecordPrefix::try_new(raw)?.as_str(), expected);
        Ok(())
    })?;
    assert!(RecordPrefix::try_new("a".repeat(RecordPrefix::MAX_CHARS)).is_ok());
    assert_eq!(
        RecordPrefix::try_new("a".repeat(RecordPrefix::MAX_CHARS + 1)),
        Err(RecordPrefixError::TooLong {
            max: RecordPrefix::MAX_CHARS,
            actual: RecordPrefix::MAX_CHARS + 1
        })
    );
    assert_eq!(
        RecordPrefix::try_new("a\nb"),
        Err(RecordPrefixError::ControlCharacters)
    );
    Ok(())
}

#[test]
fn a_record_title_has_room_for_a_file_name() {
    assert!(RecordTitle::try_new("a".repeat(RecordTitle::MAX_CHARS)).is_ok());
    assert!(RecordTitle::try_new("a".repeat(RecordTitle::MAX_CHARS + 1)).is_err());
    assert_eq!(RecordTitle::try_new(" "), Err(RecordTitleError::Empty));
    assert_eq!(
        RecordTitle::try_new("a\tb"),
        Err(RecordTitleError::ControlCharacters)
    );
}

#[test]
fn a_short_description_is_refused_and_never_cut() -> Result<(), ShortDescriptionError> {
    let full = "界".repeat(ShortDescription::MAX_CHARS);
    assert_eq!(
        ShortDescription::try_new(format!("  {full}  "))?.as_str(),
        full
    );
    assert!(matches!(
        ShortDescription::try_new(format!("{full}é")),
        Err(ShortDescriptionError::TooLong { .. })
    ));
    assert_eq!(
        ShortDescription::try_new("one\ntwo"),
        Err(ShortDescriptionError::ControlCharacters)
    );
    Ok(())
}

#[test]
fn tag_external_key_link_relation_description_and_reasons_cover_all_variants()
-> Result<(), Box<dyn std::error::Error>> {
    let t = Tag::try_new("  Travel  ")?;
    assert_eq!(t.as_str(), "travel");
    let ru = Tag::try_new("  Паспорт ")?;
    assert_eq!(ru.as_str(), "паспорт");
    assert_eq!(Tag::try_new("   "), Err(TagError::Empty));
    assert_eq!(
        Tag::try_new("t".repeat(Tag::MAX_CHARS + 1)),
        Err(TagError::TooLong {
            max: Tag::MAX_CHARS,
            actual: Tag::MAX_CHARS + 1
        })
    );
    assert_eq!(Tag::try_new("bad\ntag"), Err(TagError::ControlCharacters));

    let k = ExternalKey::try_new("  google_doc:123  ")?;
    assert_eq!(k.as_str(), "google_doc:123");
    assert!(!k.is_import());
    let connected_account = "0123456789abcdef".repeat(2);
    [
        (format!("email:{connected_account}:1"), true),
        (format!("thread:{connected_account}:"), true),
        (
            format!("paperless:{connected_account}:7:detached:01234567"),
            true,
        ),
        (format!("email:{connected_account}"), false),
        (
            format!("email:{}:1", connected_account.to_uppercase()),
            false,
        ),
        (format!("note:{connected_account}:1"), false),
        ("email:trip".to_string(), false),
    ]
    .into_iter()
    .try_for_each(|(key, import)| {
        assert_eq!(ExternalKey::try_new(&key)?.is_import(), import, "{key}");
        Ok::<_, ExternalKeyError>(())
    })?;
    assert_eq!(ExternalKey::try_new(" "), Err(ExternalKeyError::Empty));
    assert_eq!(
        ExternalKey::try_new("k".repeat(ExternalKey::MAX_CHARS + 1)),
        Err(ExternalKeyError::TooLong {
            max: ExternalKey::MAX_CHARS,
            actual: ExternalKey::MAX_CHARS + 1
        })
    );
    assert_eq!(
        ExternalKey::try_new("bad\0key"),
        Err(ExternalKeyError::ControlCharacters)
    );

    let rel = LinkRelation::try_new("  Evidence_For ")?;
    assert_eq!(rel.as_str(), "evidence_for");
    assert_eq!(LinkRelation::try_new("  "), Err(LinkRelationError::Empty));
    assert_eq!(
        LinkRelation::try_new("a".repeat(LinkRelation::MAX_CHARS + 1)),
        Err(LinkRelationError::TooLong {
            max: LinkRelation::MAX_CHARS,
            actual: LinkRelation::MAX_CHARS + 1
        })
    );
    assert_eq!(
        LinkRelation::try_new("1part"),
        Err(LinkRelationError::InvalidStart)
    );
    assert_eq!(
        LinkRelation::try_new("part-of"),
        Err(LinkRelationError::InvalidCharacters)
    );

    assert_eq!(ShortDescription::default().as_str(), "");
    let desc = ShortDescription::try_new("  Lease exhibit A  ")?;
    assert_eq!(desc.as_str(), "Lease exhibit A");
    assert_eq!(
        ShortDescription::try_new("d".repeat(ShortDescription::MAX_CHARS + 1)),
        Err(ShortDescriptionError::TooLong {
            max: ShortDescription::MAX_CHARS,
            actual: ShortDescription::MAX_CHARS + 1
        })
    );
    assert_eq!(
        ShortDescription::try_new("bad\ndesc"),
        Err(ShortDescriptionError::ControlCharacters)
    );

    let r = AuditReason::parse_or_default(None, "Default reason")?;
    assert_eq!(r.as_str(), "Default reason");
    assert_eq!(
        AuditReason::parse_or_default(Some("   "), "Fallback")?.as_str(),
        "Fallback"
    );
    assert_eq!(AuditReason::try_new("   "), Err(AuditReasonError::Empty));
    assert_eq!(
        AuditReason::try_new("a".repeat(AuditReason::MAX_CHARS + 1)),
        Err(AuditReasonError::TooLong {
            max: AuditReason::MAX_CHARS,
            actual: AuditReason::MAX_CHARS + 1
        })
    );
    assert_eq!(
        AuditReason::try_new("bad\nreason"),
        Err(AuditReasonError::ControlCharacters)
    );
    Ok(())
}

#[test]
fn a_text_is_kept_as_written() -> Result<(), ValidationError> {
    [
        String::new(),
        "  ## Plan\n\n- Passports\t(2)\n".to_string(),
        "\u{e9}".repeat(1_000_000),
        // An old text or a mail can hide something, and must still open.
        "in\u{AD}voice\u{202E}".to_string(),
    ]
    .into_iter()
    .try_for_each(|text| {
        assert_eq!(
            RecordText::try_new(text.as_str().into())?.as_ref().expose(),
            text
        );
        Ok::<_, ValidationError>(())
    })?;
    assert_eq!(
        RecordText::try_new("a\0b".into()),
        Err(RecordTextError::NulByte)
    );
    assert_eq!(
        RecordText::try_entered("a\0b"),
        Err(RecordTextError::NulByte)
    );
    let hidden = RecordText::try_entered("caf\u{e9} \u{E0041}").err();
    assert_eq!(
        hidden.map(|err| err.to_string()).as_deref(),
        Some(
            "`text` must not contain characters that hide text or turn it around. The first is character 6, U+E0041."
        )
    );
    Ok(())
}

#[rstest]
#[case::turned_around("a\u{202E}b")]
#[case::tag_letters("a\u{E0041}")]
#[case::selector_after_a_letter("a\u{FE0F}")]
#[case::many_selectors("\u{2764}\u{FE0F}\u{FE0F}")]
#[case::joiner_in_a_word("a\u{200D}b")]
#[case::empty_korean_letter("a\u{3164}")]
#[case::never_closed("\u{5D0} \u{2067}a")]
fn no_name_or_text_hides_something(#[case] text: &str) {
    assert!(DocumentTitle::try_new(text).is_err());
    assert!(RecordTitle::try_new(text).is_err());
    assert!(RecordPrefix::try_new(format!("Travel/{text}")).is_err());
    assert!(Tag::try_new(text).is_err());
    assert!(ExternalKey::try_new(text).is_err());
    assert!(ShortDescription::try_new(text).is_err());
    assert!(AuditReason::try_new(text).is_err());
    assert!(DisplayName::try_new(text).is_err());
    assert!(AgentName::try_new(text).is_err());
    assert!(ConnectedAccountName::try_new(text).is_err());
    assert!(UploadFilename::try_new(text).is_err());
    assert!(RecordText::try_entered(text).is_err());
}

#[rstest]
#[case::noise("\u{FEFF}in\u{AD}voice\u{200B} ", "invoice")]
#[case::emoji(
    "\u{2764}\u{FE0F}\u{200D}\u{1F525}",
    "\u{2764}\u{FE0F}\u{200D}\u{1F525}"
)]
#[case::persian("\u{645}\u{6CC}\u{200C}\u{62E}", "\u{645}\u{6CC}\u{200C}\u{62E}")]
#[case::japanese("\u{845B}\u{E0100}", "\u{845B}\u{E0100}")]
fn a_name_loses_only_its_noise(#[case] text: &str, #[case] saved: &str) -> anyhow::Result<()> {
    assert_eq!(DocumentTitle::try_new(text)?.as_str(), saved);
    assert_eq!(RecordTitle::try_new(text)?.as_str(), saved);
    assert_eq!(RecordPrefix::try_new(text)?.as_str(), saved);
    assert_eq!(Tag::try_new(text)?.as_str(), saved);
    assert_eq!(ShortDescription::try_new(text)?.as_str(), saved);
    assert_eq!(AuditReason::try_new(text)?.as_str(), saved);
    assert_eq!(DisplayName::try_new(text)?.as_str(), saved);
    assert_eq!(AgentName::try_new(text)?.as_str(), saved);
    assert_eq!(ConnectedAccountName::try_new(text)?.as_str(), saved);
    assert_eq!(UploadFilename::try_new(text)?.as_str(), saved);
    assert_eq!(
        RecordText::try_entered(text)?.as_ref().expose().trim(),
        saved
    );
    Ok(())
}

#[test]
fn a_cut_through_a_flag_leaves_no_hidden_letters() -> anyhow::Result<()> {
    let flag = "\u{1F3F4}\u{E0067}\u{E0062}\u{E0065}\u{E006E}\u{E0067}\u{E007F}";
    let start = "a".repeat(DocumentTitle::MAX_CHARS - 3);
    let title = DocumentTitle::try_truncated(format!("{start}{flag}"))?;
    assert_eq!(title.as_str(), format!("{start}\u{1F3F4}\u{FFFD}\u{FFFD}"));
    assert_eq!(
        DocumentTitle::try_truncated("a\u{202E}b")?.as_str(),
        "a\u{FFFD}b"
    );
    // A mail can have such a subject.
    assert_eq!(
        DocumentTitle::try_truncated("\u{200D}")?.as_str(),
        "\u{FFFD}"
    );
    let start = "a".repeat(UploadFilename::MAX_CHARS - 7);
    assert_eq!(
        UploadFilename::sanitize_truncated(&format!("{start}{flag}.pdf")),
        Some(format!("{start}\u{1F3F4}.pdf"))
    );
    assert_eq!(
        UploadFilename::sanitize_truncated("in\u{AD}voice\u{202E}fdp.exe").as_deref(),
        Some("invoicefdp.exe")
    );
    // The folder or a character that goes too gave the sign of direction its use.
    [
        ("\u{5D0}/a\u{200F}.pdf", "a.pdf"),
        ("\u{5D0} a\u{200F}\u{202E}b.pdf", "\u{5D0} ab.pdf"),
    ]
    .into_iter()
    .try_for_each(|(raw, saved)| {
        let name = UploadFilename::sanitize_truncated(raw).unwrap_or_default();
        assert_eq!(UploadFilename::try_new(name)?.as_str(), saved);
        anyhow::Ok(())
    })?;
    Ok(())
}

#[test]
fn a_sender_is_shortened_and_shows_what_it_hid() -> anyhow::Result<()> {
    let shortened = |raw: &str| ShortDescription::try_shortened(raw);
    assert_eq!(
        shortened("L\u{AD}ee\n <lee\u{202E}@example.com>")?.as_str(),
        "Lee <lee\u{FFFD}@example.com>"
    );
    let long = "\u{754C}".repeat(ShortDescription::MAX_CHARS + 1);
    assert_eq!(
        shortened(&long)?.as_str().chars().count(),
        ShortDescription::MAX_CHARS
    );
    assert_eq!(shortened("")?.as_str(), "");
    Ok(())
}

/// The server compares them with what another system sends, so it neither changes nor refuses them.
#[test]
fn an_id_keeps_its_hidden_characters() -> anyhow::Result<()> {
    let id = "a\u{AD}b\u{202E}c";
    assert_eq!(ImapFolder::try_new(id)?.as_str(), id);
    assert_eq!(ImapFolder::try_new(id)?.as_part()?.as_str(), id);
    assert_eq!(OidcSubject::try_new(id)?.as_str(), id);
    assert_eq!(StoredOidcIssuer::try_new(id)?.as_str(), id);
    Ok(())
}

#[rstest]
#[case::all(0..10, "Grüße \u{1F44B}!")]
#[case::whole_letters(2..4, "üß")]
#[case::to_the_end(6..100, "\u{1F44B}!")]
#[case::after_the_end(8..10, "")]
#[case::far_after_the_end(100..200, "")]
#[case::empty(3..3, "")]
fn a_page_is_cut_between_characters(
    #[case] range: std::ops::Range<usize>,
    #[case] page: &str,
) -> Result<(), RecordTextError> {
    let text: RecordText = "Grüße \u{1F44B}!".parse()?;
    assert_eq!(text.page(range), (page.parse()?, 8));
    Ok(())
}

#[test]
fn a_text_hides_itself() -> Result<(), ValidationError> {
    let text: RecordText = "DEMO-42".parse()?;
    assert_eq!(format!("{text:?}"), "RecordText([REDACTED])");
    Ok(())
}

#[test]
fn document_title_and_optional_text_rules() -> Result<(), ValidationError> {
    let full = "界".repeat(DocumentTitle::MAX_CHARS);
    let raw = format!("  {full}a  ");
    assert_eq!(DocumentTitle::try_truncated(&raw)?.as_str(), full);
    assert!(matches!(
        DocumentTitle::try_new(raw),
        Err(DocumentTitleError::TooLong { .. })
    ));
    assert_eq!(
        DocumentTitle::try_truncated(" \t\n "),
        Err(DocumentTitleError::Empty)
    );
    assert_eq!(
        DocumentTitle::try_truncated(format!("{full}\nb")),
        Err(DocumentTitleError::ControlCharacters)
    );

    let title = "Я".repeat(DocumentTitle::MAX_CHARS);
    let parsed = DocumentTitle::try_new(format!("\t{title} \n"))?;
    assert_eq!(parsed.as_str(), title);
    assert_eq!(
        DocumentTitle::try_new(" \t "),
        Err(DocumentTitleError::Empty)
    );
    assert_eq!(
        DocumentTitle::try_new(format!("{title}x")),
        Err(DocumentTitleError::TooLong {
            max: DocumentTitle::MAX_CHARS,
            actual: DocumentTitle::MAX_CHARS + 1
        })
    );
    assert_eq!(
        DocumentTitle::try_new("a\nb"),
        Err(DocumentTitleError::ControlCharacters)
    );

    [None, Some(" \t ")].into_iter().try_for_each(|input| {
        assert!(AuditReason::try_optional(input)?.is_none());
        assert!(DocumentTitle::try_optional(input)?.is_none());
        Ok::<_, ValidationError>(())
    })?;
    let long = "x".repeat(AuditReason::MAX_CHARS + 1);
    assert!(AuditReason::try_optional(Some(&long)).is_err());
    Ok(())
}

#[test]
fn tag_limits_apply_before_normalization() -> Result<(), ValidationError> {
    let tags = [" Work ".into(), "work".into(), " ".into(), "HOME".into()];
    assert_eq!(Tag::normalize_list(&tags, 4)?, ["home", "work"]);
    assert_eq!(Tag::merge_list(&tags, 2)?, ["home", "work"]);
    assert!(matches!(
        Tag::merge_list(&tags, 1),
        Err(ValidationError::TooManyTags { max_count: 1 })
    ));
    assert!(matches!(
        Tag::merge_list(["home", "bad\ntag"], 1),
        Err(ValidationError::Tag(TagError::ControlCharacters))
    ));
    assert_eq!(
        Tag::normalize_list(&tags, 3),
        Err(ValidationError::TooManyTags { max_count: 3 })
    );
    assert!(Tag::normalize_list(&["bad\ntag".into()], 1).is_err());
    Ok(())
}
