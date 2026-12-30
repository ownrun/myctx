use rstest::rstest;

use super::*;
use crate::error::ValidationError;
use crate::macros::assert_enum_roundtrip;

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
    let plugin = "0123456789abcdef".repeat(2);
    [
        (format!("email:{plugin}:1"), true),
        (format!("thread:{plugin}:"), true),
        (format!("paperless:{plugin}:7:detached:01234567"), true),
        (format!("email:{plugin}"), false),
        (format!("email:{}:1", plugin.to_uppercase()), false),
        (format!("note:{plugin}:1"), false),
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
fn a_new_text_is_kept_as_written() -> Result<(), ValidationError> {
    [
        String::new(),
        "  ## Plan\n\n- Passports\t(2)\n".to_string(),
        "\u{e9}".repeat(1_000_000),
    ]
    .into_iter()
    .try_for_each(|text| {
        assert_eq!(
            NewText::try_new(text.as_str().into())?.as_ref().expose(),
            text
        );
        Ok::<_, ValidationError>(())
    })?;
    assert_eq!(NewText::try_new("a\0b".into()), Err(NewTextError::NulByte));
    Ok(())
}

#[rstest]
#[case::all(0..10, "Grüße \u{1F44B}!")]
#[case::whole_letters(2..4, "üß")]
#[case::to_the_end(6..100, "\u{1F44B}!")]
#[case::after_the_end(8..10, "")]
#[case::far_after_the_end(100..200, "")]
#[case::empty(3..3, "")]
fn a_page_is_cut_between_characters(#[case] range: std::ops::Range<usize>, #[case] page: &str) {
    let text = OpenedText::new("Grüße \u{1F44B}!".into());
    assert_eq!(text.page(range), (OpenedText::new(page.into()), 8));
}

#[test]
fn a_text_hides_itself() -> Result<(), ValidationError> {
    let texts = (
        NewText::try_new("DEMO-42".into())?,
        OpenedText::new("DEMO-42".into()),
    );
    assert_eq!(
        format!("{texts:?}"),
        "(NewText([REDACTED]), OpenedText([REDACTED]))"
    );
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
