use super::*;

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
fn circle_name_and_space_name_cover_all_variants() -> Result<(), Box<dyn std::error::Error>> {
    let c = CircleName::try_new("  Family-2026_a  ")?;
    assert_eq!(c.as_str(), "family-2026_a");
    assert_eq!(c.to_string(), "family-2026_a");
    assert_eq!(CircleName::try_new("   "), Err(CircleNameError::Empty));
    assert_eq!(
        CircleName::try_new("a".repeat(SpaceName::MAX_CHARS + 1)),
        Err(CircleNameError::TooLong {
            max: SpaceName::MAX_CHARS,
            actual: SpaceName::MAX_CHARS + 1
        })
    );
    assert_eq!(
        CircleName::try_new("1circle"),
        Err(CircleNameError::InvalidStart)
    );
    assert_eq!(
        CircleName::try_new("-circle"),
        Err(CircleNameError::InvalidStart)
    );
    assert_eq!(
        CircleName::try_new("bad circle"),
        Err(CircleNameError::InvalidCharacters)
    );

    let s = SpaceName::try_new("  Home_1-Notes ")?;
    assert_eq!(s.as_str(), "home_1-notes");
    assert_eq!(SpaceName::try_new(""), Err(SpaceNameError::Empty));
    assert_eq!(
        SpaceName::try_new("a".repeat(SpaceName::MAX_CHARS + 1)),
        Err(SpaceNameError::TooLong {
            max: SpaceName::MAX_CHARS,
            actual: SpaceName::MAX_CHARS + 1
        })
    );
    assert_eq!(
        SpaceName::try_new("9space"),
        Err(SpaceNameError::InvalidStart)
    );
    assert_eq!(
        SpaceName::try_new("bad.space"),
        Err(SpaceNameError::InvalidCharacters)
    );

    let json = serde_json::to_string(&s)?;
    assert_eq!(serde_json::from_str::<SpaceName>(&json)?, s);
    Ok(())
}

#[test]
fn tag_external_key_and_reasons_cover_all_variants() -> Result<(), Box<dyn std::error::Error>> {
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
fn link_relation_imap_folder_source_filename_description_sha256_cover_all_variants()
-> Result<(), Box<dyn std::error::Error>> {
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

    let fname = UploadFilename::try_new("  scan.pdf ")?;
    assert_eq!(fname.as_str(), "scan.pdf");
    assert_eq!(
        UploadFilename::try_new("   "),
        Err(UploadFilenameError::Empty)
    );
    assert_eq!(
        UploadFilename::try_new("a".repeat(UploadFilename::MAX_CHARS + 1)),
        Err(UploadFilenameError::TooLong {
            max: UploadFilename::MAX_CHARS,
            actual: UploadFilename::MAX_CHARS + 1
        })
    );
    assert_eq!(
        UploadFilename::try_new("bad\0.pdf"),
        Err(UploadFilenameError::ControlCharacters)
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

    let valid_hex = "0123456789abcdef".repeat(4);
    let hex = Sha256Hex::try_new(&valid_hex)?;
    assert_eq!(hex.as_str(), valid_hex);
    assert_eq!(
        Sha256Hex::try_new("a".repeat(63)),
        Err(Sha256HexError::InvalidLength {
            expected: 64,
            actual: 63
        })
    );
    assert_eq!(
        Sha256Hex::try_new("A".repeat(64)),
        Err(Sha256HexError::InvalidHexCharacters)
    );
    assert_eq!(
        Sha256Hex::try_new(format!("{}g", "a".repeat(63))),
        Err(Sha256HexError::InvalidHexCharacters)
    );
    Ok(())
}

#[test]
fn document_title_truncation_keeps_nonempty_and_control_rules() -> Result<(), DocumentTitleError> {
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
    Ok(())
}

#[test]
fn document_titles_trim_edges_and_count_characters() -> Result<(), DocumentTitleError> {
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
    Ok(())
}

#[test]
fn secret_keys_preserve_exact_identity_and_count_characters() -> Result<(), SecretFieldKeyError> {
    let key = "名".repeat(SecretFieldKey::MAX_CHARS);
    assert_eq!(SecretFieldKey::try_new(&key)?.as_str(), key);
    assert_ne!(
        SecretFieldKey::try_new(" pin ")?,
        SecretFieldKey::try_new("pin")?
    );
    assert_eq!(
        SecretFieldKey::try_new("  "),
        Err(SecretFieldKeyError::Empty)
    );
    assert_eq!(
        SecretFieldKey::try_new(format!("{key} ")),
        Err(SecretFieldKeyError::TooLong)
    );
    assert_eq!(
        SecretFieldKey::try_new("pin\n"),
        Err(SecretFieldKeyError::ControlCharacters)
    );
    Ok(())
}

#[test]
fn optional_text_distinguishes_blank_and_invalid_input() -> Result<(), ValidationError> {
    [None, Some(" \t ")].into_iter().try_for_each(|raw| {
        assert!(AuditReason::try_optional(raw)?.is_none());
        assert!(McpAuditReason::try_optional(raw)?.is_none());
        assert!(ImapFolder::try_optional(raw)?.is_none());
        assert!(SourceName::try_optional(raw)?.is_none());
        assert!(DocumentTitle::try_optional(raw)?.is_none());
        Ok::<_, ValidationError>(())
    })?;
    let folder = ImapFolder::try_optional(Some(" inbox "))?;
    assert_eq!(folder.as_ref().map(ImapFolder::as_str), Some("INBOX"));
    assert!(ImapFolder::try_optional(Some("a\nb")).is_err());
    let long = "x".repeat(McpAuditReason::MAX_CHARS + 1);
    assert!(AuditReason::try_optional(Some(&long))?.is_some());
    assert!(McpAuditReason::try_optional(Some(&long)).is_err());
    Ok(())
}

#[test]
fn optional_space_defaults_only_for_missing_or_blank_input() -> Result<(), SpaceNameError> {
    assert_eq!(SpaceName::try_optional(None)?, None);
    assert_eq!(SpaceName::try_optional(Some("  "))?, None);
    assert_eq!(
        SpaceName::try_optional(Some("  Home "))?,
        Some(SpaceName::try_new("home")?)
    );
    assert!(SpaceName::try_optional(Some("bad space")).is_err());
    Ok(())
}

#[test]
fn agent_name_and_digest_ids_enforce_domain_rules() -> Result<(), ValidationError> {
    let name = AgentName::try_new("  Research Assistant  ")?;
    assert_eq!(name.as_str(), "Research Assistant");
    assert_eq!(AgentName::try_new("  \t "), Err(AgentNameError::Empty));
    assert_eq!(
        AgentName::try_new("a".repeat(AgentName::MAX_CHARS + 1)),
        Err(AgentNameError::TooLong {
            max: AgentName::MAX_CHARS,
            actual: AgentName::MAX_CHARS + 1,
        })
    );
    assert_eq!(
        AgentName::try_new("line1\nline2"),
        Err(AgentNameError::ControlCharacters)
    );

    let digest = "0123456789abcdef".repeat(4);
    assert_eq!(AgentId::try_new(&digest)?.as_str(), digest);
    assert_eq!(SecretFieldId::try_new(&digest)?.as_str(), digest);
    assert_eq!(ConnectionId::try_new(&digest)?.as_str(), digest);
    assert!(AgentId::try_new("not-a-digest").is_err());
    assert!(SecretFieldId::try_new("A".repeat(64)).is_err());
    assert!(ConnectionId::try_new("0".repeat(63)).is_err());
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
