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
#[case::document_uuid(ValidationError::from(DocumentUuidError::NilUuid))]
#[case::file_uuid(ValidationError::from(FileUuidError::NilUuid))]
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
#[case::secret_field_key(ValidationError::from(SecretFieldKeyError::Empty))]
#[case::external_key(ValidationError::from(ExternalKeyError::Empty))]
#[case::audit_reason(ValidationError::from(AuditReasonError::Empty))]
#[case::mcp_audit_reason(ValidationError::from(McpAuditReasonError::Empty))]
#[case::link_relation(ValidationError::from(LinkRelationError::Empty))]
#[case::imap_folder(ValidationError::from(ImapFolderError::Empty))]
#[case::source_name(ValidationError::from(SourceNameError::Empty))]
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
#[case::age_recipient(ValidationError::from(AgeRecipientError::SecretKeyInConfig))]
fn validation_error_display_is_non_empty(#[case] err: ValidationError) {
    assert!(!err.to_string().is_empty());
}
