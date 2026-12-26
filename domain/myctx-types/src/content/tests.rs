use super::*;
use crate::error::ValidationError;
use crate::ids::FileUuid;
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

    assert_enum_roundtrip(ListingMode::VARIANTS)?;
    assert!("recent".parse::<ListingMode>().is_err());
    Ok(())
}

#[test]
fn short_description_only_relaxes_length_on_request() -> Result<(), ShortDescriptionError> {
    let full = "界".repeat(ShortDescription::MAX_CHARS);
    assert_eq!(ShortDescription::try_truncated("  ")?.as_str(), "");
    assert_eq!(ShortDescription::try_truncated(&full)?.as_str(), full);
    let long = format!("  {full}é  ");
    assert_eq!(ShortDescription::try_truncated(&long)?.as_str(), full);
    assert!(matches!(
        ShortDescription::try_new(long),
        Err(ShortDescriptionError::TooLong { .. })
    ));
    [
        "one\ntwo".into(),
        format!("{full}\0x"),
        format!("{}\tx", "a".repeat(ShortDescription::MAX_CHARS - 1)),
    ]
    .into_iter()
    .for_each(|invalid| {
        assert_eq!(
            ShortDescription::try_truncated(invalid),
            Err(ShortDescriptionError::ControlCharacters)
        );
    });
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
    let source = "0123456789abcdef".repeat(2);
    [
        (format!("email:{source}:1"), true),
        (format!("thread:{source}:"), true),
        (format!("paperless:{source}:7:detached:01234567"), true),
        (format!("email:{source}"), false),
        (format!("email:{}:1", source.to_uppercase()), false),
        (format!("note:{source}:1"), false),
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
    assert_eq!(rel, LinkRelation::evidence_for());
    [
        (LinkRelation::related_to(), "related_to"),
        (LinkRelation::part_of(), "part_of"),
        (LinkRelation::evidence_for(), "evidence_for"),
        (LinkRelation::supersedes(), "supersedes"),
    ]
    .into_iter()
    .try_for_each(|(preset, expected)| -> Result<(), LinkRelationError> {
        assert_eq!(preset.as_str(), expected);
        assert_eq!(LinkRelation::try_new(expected)?, preset);
        Ok(())
    })?;
    let rel_json = serde_json::to_string(&rel)?;
    assert_eq!(serde_json::from_str::<LinkRelation>(&rel_json)?, rel);
    assert!(serde_json::from_str::<LinkRelation>("\"part-of\"").is_err());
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

    let mr = McpAuditReason::try_new("  updated hotel  ")?;
    assert_eq!(mr.as_str(), "updated hotel");
    assert_eq!(
        McpAuditReason::try_new("   "),
        Err(McpAuditReasonError::Empty)
    );
    assert_eq!(
        McpAuditReason::try_new("x".repeat(McpAuditReason::MAX_CHARS + 1)),
        Err(McpAuditReasonError::TooLong {
            max: McpAuditReason::MAX_CHARS,
            actual: McpAuditReason::MAX_CHARS + 1
        })
    );
    assert_eq!(
        McpAuditReason::try_new("bad\rreason"),
        Err(McpAuditReasonError::ControlCharacters)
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
        assert!(McpAuditReason::try_optional(input)?.is_none());
        assert!(DocumentTitle::try_optional(input)?.is_none());
        Ok::<_, ValidationError>(())
    })?;
    let long = "x".repeat(McpAuditReason::MAX_CHARS + 1);
    assert!(AuditReason::try_optional(Some(&long))?.is_some());
    assert!(McpAuditReason::try_optional(Some(&long)).is_err());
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

#[test]
fn search_match_and_secret_file_ref_roundtrip() -> anyhow::Result<()> {
    let file_id = FileUuid::now_v7();
    let samples = vec![
        SearchMatch::SecretField {
            key: "policy_pin".to_string(),
        },
        SearchMatch::SecretFile {
            file_id,
            filename: "id-card.pdf".to_string(),
            page: Some(2),
        },
        SearchMatch::File {
            file_id,
            filename: "policy.pdf".to_string(),
            page: None,
            excerpt: Some("Coverage until 2027".to_string()),
        },
    ];

    assert!(samples[0].is_secret_field());
    assert_eq!(samples[0].file_id(), None);
    assert_eq!(samples[0].filename(), None);
    assert_eq!(samples[0].page(), None);
    assert_eq!(samples[0].label(), "Secret field: policy_pin");
    assert_eq!(samples[0].unique_key(), "key:policy_pin");

    assert_eq!(samples[1].file_id(), Some(file_id));
    assert_eq!(samples[1].filename(), Some("id-card.pdf"));
    assert_eq!(samples[1].page(), Some(2));
    assert_eq!(samples[1].excerpt(), None);
    assert_eq!(samples[1].label(), "Secret file: id-card.pdf (page 2)");
    assert_eq!(samples[1].unique_key(), format!("sfile:{file_id}:2"));

    assert_eq!(samples[2].file_id(), Some(file_id));
    assert_eq!(samples[2].filename(), Some("policy.pdf"));
    assert_eq!(samples[2].page(), None);
    assert_eq!(samples[2].excerpt(), Some("Coverage until 2027"));
    assert_eq!(samples[2].label(), "File: policy.pdf");
    assert_eq!(samples[2].unique_key(), format!("file:{file_id}"));

    let json = serde_json::to_string(&samples)?;
    let back: Vec<SearchMatch> = serde_json::from_str(&json)?;
    assert_eq!(back, samples);

    let file_ref = SecretFileRef {
        file_id,
        filename: "passport.pdf".to_string(),
    };
    let file_json = serde_json::to_value(&file_ref)?;
    assert_eq!(
        file_json,
        serde_json::json!({
            "file_id": file_id,
            "filename": "passport.pdf",
        })
    );
    assert_eq!(
        serde_json::from_value::<SecretFileRef>(file_json)?,
        file_ref
    );
    Ok(())
}
