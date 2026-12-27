use rstest::rstest;

use super::*;

#[test]
fn multibyte_utf8_ascii_slug_inputs_report_char_errors_not_byte_length() {
    let cyrillic_40 = "а".repeat(40); // 40 chars, 80 UTF-8 bytes
    let prefixed_cyrillic = format!("a{}", "а".repeat(40));

    assert_eq!(
        Username::try_new(&cyrillic_40),
        Err(UsernameError::InvalidStart)
    );
    assert_eq!(
        Username::try_new(&prefixed_cyrillic),
        Err(UsernameError::InvalidCharacters)
    );

    assert_eq!(
        CircleName::try_new(&cyrillic_40),
        Err(CircleNameError::InvalidStart)
    );
    assert_eq!(
        CircleName::try_new(&prefixed_cyrillic),
        Err(CircleNameError::InvalidCharacters)
    );

    assert_eq!(
        SpaceName::try_new(&cyrillic_40),
        Err(SpaceNameError::InvalidStart)
    );
    assert_eq!(
        SpaceName::try_new(&prefixed_cyrillic),
        Err(SpaceNameError::InvalidCharacters)
    );

    assert_eq!(
        LinkRelation::try_new(&cyrillic_40),
        Err(LinkRelationError::InvalidStart)
    );
    assert_eq!(
        LinkRelation::try_new(&prefixed_cyrillic),
        Err(LinkRelationError::InvalidCharacters)
    );

    let cyrillic_32 = "а".repeat(32); // 32 chars, 64 UTF-8 bytes
    assert_eq!(
        Sha256Hex::try_new(&cyrillic_32),
        Err(Sha256HexError::InvalidHexCharacters)
    );
}

#[rstest]
#[case::user_id(ValidationError::from(UserIdError::NilUuid))]
#[case::document_uuid(ValidationError::from(DocumentUuidError::NilUuid))]
#[case::file_uuid(ValidationError::from(FileUuidError::NilUuid))]
#[case::field_version_uuid(ValidationError::from(FieldVersionUuidError::NilUuid))]
#[case::upload_uuid(ValidationError::from(UploadUuidError::NilUuid))]
#[case::source_uuid(ValidationError::from(SourceUuidError::NilUuid))]
#[case::session_uuid(ValidationError::from(SessionUuidError::NilUuid))]
#[case::approval_uuid(ValidationError::from(ApprovalUuidError::NilUuid))]
#[case::secret_request_uuid(ValidationError::from(SecretRequestUuidError::NilUuid))]
#[case::auth_tx_uuid(ValidationError::from(AuthTxUuidError::NilUuid))]
#[case::username(ValidationError::from(UsernameError::Empty))]
#[case::display_name(ValidationError::from(DisplayNameError::ControlCharacters))]
#[case::oidc_issuer(ValidationError::from(OidcIssuerError::InvalidUrl))]
#[case::stored_oidc_issuer(ValidationError::from(StoredOidcIssuerError::Empty))]
#[case::oidc_subject(ValidationError::from(OidcSubjectError::Empty))]
#[case::invite_ttl_hours(ValidationError::from(InviteTtlHoursError::OutOfRange { min: 1, max: 168, actual: 0 }))]
#[case::circle_name(ValidationError::from(CircleNameError::Empty))]
#[case::space_name(ValidationError::from(SpaceNameError::Empty))]
#[case::tag(ValidationError::from(TagError::Empty))]
#[case::document_title(ValidationError::from(DocumentTitleError::Empty))]
#[case::record_title(ValidationError::from(RecordTitleError::Empty))]
#[case::record_prefix(ValidationError::from(RecordPrefixError::ControlCharacters))]
#[case::document_body(ValidationError::from(DocumentBodyError::NulByte))]
#[case::agent_name(ValidationError::from(AgentNameError::Empty))]
#[case::secret_field_key(ValidationError::from(SecretFieldKeyError::Empty))]
#[case::external_key(ValidationError::from(ExternalKeyError::Empty))]
#[case::audit_reason(ValidationError::from(AuditReasonError::Empty))]
#[case::link_relation(ValidationError::from(LinkRelationError::Empty))]
#[case::imap_folder(ValidationError::from(ImapFolderError::Empty))]
#[case::imap_uid(ValidationError::from(ImapUidError::Zero))]
#[case::imap_uid_validity(ValidationError::from(ImapUidValidityError::Zero))]
#[case::paperless_doc_id(ValidationError::from(PaperlessDocIdError::OutOfRange { min: 1, max: PaperlessDocId::MAX, actual: 0 }))]
#[case::source_name(ValidationError::from(SourceNameError::Empty))]
#[case::source_prefix(ValidationError::from(SourcePrefixError::InvalidFormat))]
#[case::upload_filename(ValidationError::from(UploadFilenameError::Empty))]
#[case::short_description(ValidationError::from(ShortDescriptionError::ControlCharacters))]
#[case::sha256_hex(ValidationError::from(Sha256HexError::InvalidHexCharacters))]
#[case::oidc_provider_id(ValidationError::from(OidcProviderIdError::Empty))]
#[case::email_domain(ValidationError::from(EmailDomainError::InvalidDomain))]
#[case::allowed_email(ValidationError::from(AllowedEmailError::InvalidFormat))]
#[case::store_name(ValidationError::from(StoreNameError::Empty))]
#[case::blob_id(ValidationError::from(BlobIdError::NotUuidV7))]
#[case::store_id(ValidationError::from(StoreIdError::NilUuid))]
#[case::store_blob_uri(ValidationError::from(StoreBlobUriError::InvalidPrefix))]
#[case::s3_bucket(ValidationError::from(S3BucketError::DisallowedPattern))]
#[case::s3_prefix(ValidationError::from(S3PrefixError::PathTraversal))]
#[case::s3_region(ValidationError::from(S3RegionError::Empty))]
#[case::generation_commitment(ValidationError::from(GenerationCommitmentError::InvalidHex))]
#[case::audit_action(ValidationError::from(AuditActionError::Empty))]
#[case::embedding_profile(ValidationError::from(EmbeddingProfileError::Empty))]
#[case::mime_type(ValidationError::from(MimeTypeError::InvalidFormat))]
#[case::age_recipient(ValidationError::from(AgeRecipientError::SecretKeyInConfig))]
fn validation_error_display_is_non_empty(#[case] err: ValidationError) {
    assert!(!err.to_string().is_empty());
}

#[test]
fn validated_string_newtypes_support_direct_str_partial_eq_and_uniform_traits() -> anyhow::Result<()>
{
    fn assert_reverse_str_eq<T>(val: &T, expected: &str)
    where
        for<'a> &'a str: PartialEq<T>,
        str: PartialEq<T>,
        String: PartialEq<T>,
    {
        let owned = expected.to_string();
        assert!(expected == *val);
        assert!(*expected == *val);
        assert!(owned == *val);
    }

    fn assert_string_newtype_ergonomics<T>(val: T, expected: &str)
    where
        T: PartialEq<str>
            + PartialEq<String>
            + Ord
            + std::hash::Hash
            + std::fmt::Display
            + std::str::FromStr
            + Clone,
        for<'a> T: PartialEq<&'a str>,
        for<'a> &'a str: PartialEq<T>,
        str: PartialEq<T>,
        String: PartialEq<T>,
    {
        let owned = expected.to_string();
        assert!(val == *expected);
        assert!(val == expected);
        assert!(val == owned);
        assert_reverse_str_eq(&val, expected);
        assert_eq!(val.to_string().as_bytes(), expected.as_bytes());
        assert!(expected.parse::<T>().is_ok());

        let mut set = std::collections::HashSet::new();
        set.insert(val.clone());
        assert!(set.contains(&val));

        let mut btree = std::collections::BTreeSet::new();
        btree.insert(val.clone());
        assert!(btree.contains(&val));
    }

    let space = SpaceName::try_new("alice")?;
    let member = Username::try_new("bob")?;
    let circle = CircleName::try_new("family")?;
    let title = DocumentTitle::try_new("Passport")?;
    let secret_key = SecretFieldKey::try_new("api_token")?;
    let oidc_email = OidcEmail::try_new("Alice@example.com")?;
    let tag = Tag::try_new("travel")?;
    let hex64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    let owned_alice = String::from("alice");
    assert_eq!(space, "alice");
    assert_eq!("alice", space);
    assert_eq!(&space, "alice");
    assert_eq!("alice", &space);
    assert_eq!(space, owned_alice);
    assert_eq!(owned_alice, space);
    assert_ne!(space, "bob");
    assert_eq!(member, "bob");
    assert_eq!(circle, "family");

    assert_string_newtype_ergonomics(member, "bob");
    assert_string_newtype_ergonomics(DisplayName::try_new("Alice")?, "Alice");
    assert_string_newtype_ergonomics(
        OidcIssuer::try_new("https://id.example.com")?,
        "https://id.example.com",
    );
    assert_string_newtype_ergonomics(
        StoredOidcIssuer::try_new("https://id.example.com")?,
        "https://id.example.com",
    );
    assert_string_newtype_ergonomics(OidcSubject::try_new("sub-1")?, "sub-1");
    assert_string_newtype_ergonomics(OidcProviderId::try_new("dex")?, "dex");
    assert_string_newtype_ergonomics(EmailDomain::try_new("example.com")?, "example.com");
    assert_string_newtype_ergonomics(oidc_email, "Alice@example.com");
    assert_string_newtype_ergonomics(
        AllowedEmail::try_new("alice@example.com")?,
        "alice@example.com",
    );
    assert_string_newtype_ergonomics(circle, "family");
    assert_string_newtype_ergonomics(space, "alice");
    assert_string_newtype_ergonomics(tag, "travel");
    assert_string_newtype_ergonomics(ExternalKey::try_new("note:1")?, "note:1");
    assert_string_newtype_ergonomics(AuditReason::try_new("cleanup")?, "cleanup");
    assert_string_newtype_ergonomics(LinkRelation::try_new("related_to")?, "related_to");
    assert_string_newtype_ergonomics(ImapFolder::try_new("INBOX")?, "INBOX");
    assert_string_newtype_ergonomics(SourceName::try_new("Main Mail")?, "Main Mail");
    assert_string_newtype_ergonomics(UploadFilename::try_new("doc.pdf")?, "doc.pdf");
    assert_string_newtype_ergonomics(ShortDescription::try_new("Shared docs")?, "Shared docs");
    assert_string_newtype_ergonomics(Sha256Hex::try_new(hex64)?, hex64);
    assert_string_newtype_ergonomics(title, "Passport");
    assert_string_newtype_ergonomics(AgentName::try_new("Assistant")?, "Assistant");
    assert_string_newtype_ergonomics(AgentId::try_new(hex64)?, hex64);
    assert_string_newtype_ergonomics(SecretFieldId::try_new(hex64)?, hex64);
    assert_string_newtype_ergonomics(ConnectionId::try_new(hex64)?, hex64);
    assert_string_newtype_ergonomics(secret_key, "api_token");
    assert_string_newtype_ergonomics(SourcePrefix::try_new("01234567")?, "01234567");
    assert_string_newtype_ergonomics(StoreName::try_new("primary")?, "primary");
    assert_string_newtype_ergonomics(S3Bucket::try_new("my-bucket")?, "my-bucket");
    assert_string_newtype_ergonomics(S3Prefix::try_new("prod/blobs")?, "prod/blobs");
    assert_string_newtype_ergonomics(S3Region::try_new("us-east-1")?, "us-east-1");
    assert_string_newtype_ergonomics(GenerationCommitment::try_new(hex64)?, hex64);
    let recipient = test_pq_age_recipient(1)?;
    assert_string_newtype_ergonomics(AgeRecipient::try_new(&recipient)?, &recipient);
    Ok(())
}
