use uuid::Uuid;

use super::*;
use crate::macros::assert_enum_roundtrip;

#[test]
fn file_and_storage_enums_roundtrip() -> anyhow::Result<()> {
    assert_enum_roundtrip(FileKind::VARIANTS)?;
    assert_eq!(
        FileKind::parse_case_insensitive(" PDF "),
        Some(FileKind::Pdf)
    );
    assert_eq!(FileKind::parse_case_insensitive("audio"), None);

    assert_enum_roundtrip(PreviewKind::VARIANTS)?;
    assert!("video".parse::<PreviewKind>().is_err());

    assert_enum_roundtrip(MultipartUploadStatus::VARIANTS)?;
    assert!(!MultipartUploadStatus::Initializing.is_terminal());
    assert!(!MultipartUploadStatus::Open.is_terminal());
    assert!(!MultipartUploadStatus::Completing.is_terminal());
    assert!(!MultipartUploadStatus::ObjectCommitted.is_terminal());
    assert!(!MultipartUploadStatus::AbortRequested.is_terminal());
    assert!(MultipartUploadStatus::Published.is_terminal());
    assert!(MultipartUploadStatus::Aborted.is_terminal());
    assert!("unknown".parse::<MultipartUploadStatus>().is_err());

    assert_enum_roundtrip(StoreKind::VARIANTS)?;
    assert!("gcs".parse::<StoreKind>().is_err());
    Ok(())
}

#[test]
fn upload_filename_and_sha256_hex_cover_all_variants() -> Result<(), Box<dyn std::error::Error>> {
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
fn store_name_covers_all_variants_sanitization_and_serde() -> Result<(), Box<dyn std::error::Error>>
{
    let name = StoreName::try_new("  My_R2  ")?;
    assert_eq!(name.as_str(), "my_r2");
    assert_eq!(name.env_suffix(), "MY_R2");
    assert_eq!(StoreName::parse_strict("myb2")?.as_str(), "myb2");
    assert_eq!(
        StoreName::try_new("a".repeat(StoreName::MAX_CHARS))?.len(),
        StoreName::MAX_CHARS
    );

    assert_eq!(StoreName::try_new("   "), Err(StoreNameError::Empty));
    assert_eq!(
        StoreName::try_new("a".repeat(StoreName::MAX_CHARS + 1)),
        Err(StoreNameError::TooLong {
            max: StoreName::MAX_CHARS,
            actual: StoreName::MAX_CHARS + 1,
        })
    );
    assert_eq!(StoreName::try_new("1b2"), Err(StoreNameError::InvalidStart));
    assert_eq!(StoreName::try_new("_b2"), Err(StoreNameError::InvalidStart));
    assert_eq!(
        StoreName::try_new("my-r2"),
        Err(StoreNameError::InvalidCharacters)
    );
    assert_eq!(
        StoreName::parse_strict("MyB2"),
        Err(StoreNameError::InvalidStart)
    );
    assert_eq!(
        StoreName::parse_strict(" myb2 "),
        Err(StoreNameError::InvalidStart)
    );
    StoreName::RESERVED.iter().for_each(|reserved| {
        assert_eq!(
            StoreName::try_new(*reserved),
            Err(StoreNameError::Reserved((*reserved).to_string()))
        );
    });

    let json = serde_json::to_string(&name)?;
    assert_eq!(json, "\"my_r2\"");
    assert_eq!(serde_json::from_str::<StoreName>(&json)?, name);
    assert!(serde_json::from_str::<StoreName>("\"my-r2\"").is_err());
    assert!(serde_json::from_str::<StoreName>("\"sha256\"").is_err());
    Ok(())
}

#[test]
fn blob_id_and_store_id_enforce_rfc9562_uuidv7() -> Result<(), Box<dyn std::error::Error>> {
    let v7 = Uuid::now_v7();
    let v4 = Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000")?;

    let bid = BlobId::from_uuid(v7)?;
    assert_eq!(bid.as_uuid(), v7);
    assert_eq!(bid.into_uuid(), v7);
    assert_eq!(bid.as_bytes(), v7.as_bytes());
    let fixed = BlobId::parse_canonical("01950a1b-0000-7000-8000-00000000abef")?;
    assert_eq!(
        fixed.shard_components(),
        ("ab".to_string(), "ef".to_string())
    );
    assert_eq!(BlobId::try_new(format!("  {v7}  "))?, bid);
    assert_eq!(BlobId::parse_canonical(&v7.to_string())?, bid);
    assert_eq!(BlobId::try_new("  "), Err(BlobIdError::Empty));
    assert_eq!(BlobId::try_new("not-a-uuid"), Err(BlobIdError::InvalidUuid));
    assert_eq!(BlobId::from_uuid(Uuid::nil()), Err(BlobIdError::NilUuid));
    assert_eq!(BlobId::from_uuid(v4), Err(BlobIdError::NotUuidV7));
    assert_eq!(
        BlobId::parse_canonical(&v7.to_string().to_ascii_uppercase()),
        Err(BlobIdError::InvalidUuid)
    );
    assert_eq!(
        BlobId::parse_canonical(&format!(" {v7}")),
        Err(BlobIdError::InvalidUuid)
    );
    let bjson = serde_json::to_string(&bid)?;
    assert_eq!(serde_json::from_str::<BlobId>(&bjson)?, bid);
    assert!(serde_json::from_str::<BlobId>(&format!("\"{v4}\"")).is_err());

    let sid = StoreId::from_uuid(v7)?;
    assert_eq!(sid.as_uuid(), v7);
    assert_eq!(sid.into_uuid(), v7);
    assert_eq!(sid.as_bytes(), v7.as_bytes());
    assert_eq!(StoreId::try_new(format!(" {v7} "))?, sid);
    assert_eq!(StoreId::try_new(""), Err(StoreIdError::Empty));
    assert_eq!(StoreId::try_new("nope"), Err(StoreIdError::InvalidUuid));
    assert_eq!(StoreId::from_uuid(Uuid::nil()), Err(StoreIdError::NilUuid));
    assert_eq!(StoreId::from_uuid(v4), Err(StoreIdError::NotUuidV7));
    let sjson = serde_json::to_string(&sid)?;
    assert_eq!(serde_json::from_str::<StoreId>(&sjson)?, sid);
    Ok(())
}

#[test]
fn store_blob_uri_strictly_validates_canonical_format() -> Result<(), Box<dyn std::error::Error>> {
    let bid = BlobId::now_v7();
    let store = StoreName::try_new("my_r2")?;
    let uri = StoreBlobUri::new(store.clone(), bid);
    let rendered = uri.to_uri();
    assert_eq!(rendered, format!("store:my_r2/v1/{bid}"));

    let parsed = StoreBlobUri::parse(&rendered)?;
    assert_eq!(parsed, uri);
    assert_eq!(parsed.store_name(), &store);
    assert_eq!(parsed.blob_id(), bid);

    assert_eq!(
        StoreBlobUri::parse(&format!("blob:sha256/{}", "a".repeat(64))),
        Err(StoreBlobUriError::InvalidPrefix)
    );
    assert_eq!(
        StoreBlobUri::parse(&format!("store:my_r2/v2/{bid}")),
        Err(StoreBlobUriError::InvalidPrefix)
    );
    assert!(matches!(
        StoreBlobUri::parse(&format!("store:My_R2/v1/{bid}")),
        Err(StoreBlobUriError::InvalidStoreName(
            StoreNameError::InvalidStart
        ))
    ));
    assert!(matches!(
        StoreBlobUri::parse(&format!("store:my-r2/v1/{bid}")),
        Err(StoreBlobUriError::InvalidStoreName(
            StoreNameError::InvalidCharacters
        ))
    ));
    assert!(matches!(
        StoreBlobUri::parse(&format!("store:../v1/{bid}")),
        Err(StoreBlobUriError::InvalidStoreName(
            StoreNameError::InvalidStart
        ))
    ));
    assert!(matches!(
        StoreBlobUri::parse(&format!(
            "store:my_r2/v1/{}",
            bid.to_string().to_ascii_uppercase()
        )),
        Err(StoreBlobUriError::InvalidBlobId(BlobIdError::InvalidUuid))
    ));
    assert!(matches!(
        StoreBlobUri::parse(&format!("store:my_r2/v1/{bid}/extra")),
        Err(StoreBlobUriError::InvalidBlobId(BlobIdError::InvalidUuid))
    ));
    assert!(matches!(
        StoreBlobUri::parse("store:my_r2/v1/550e8400-e29b-41d4-a716-446655440000"),
        Err(StoreBlobUriError::InvalidBlobId(BlobIdError::NotUuidV7))
    ));

    let json = serde_json::to_string(&uri)?;
    assert_eq!(serde_json::from_str::<StoreBlobUri>(&json)?, uri);
    Ok(())
}

#[test]
fn s3_bucket_prefix_and_region_cover_all_variants() -> Result<(), Box<dyn std::error::Error>> {
    let bucket = S3Bucket::try_new("  myctx-blobs.01  ")?;
    assert_eq!(bucket.as_str(), "myctx-blobs.01");
    assert_eq!(S3Bucket::try_new("   "), Err(S3BucketError::Empty));
    assert_eq!(
        S3Bucket::try_new("ab"),
        Err(S3BucketError::InvalidLength {
            min: 3,
            max: 63,
            actual: 2,
        })
    );
    assert_eq!(
        S3Bucket::try_new("a".repeat(64)),
        Err(S3BucketError::InvalidLength {
            min: 3,
            max: 63,
            actual: 64,
        })
    );
    assert_eq!(
        S3Bucket::try_new("MyBucket"),
        Err(S3BucketError::InvalidCharacters)
    );
    assert_eq!(
        S3Bucket::try_new("bad_bucket"),
        Err(S3BucketError::InvalidCharacters)
    );
    assert_eq!(
        S3Bucket::try_new("my..bucket"),
        Err(S3BucketError::DisallowedPattern)
    );
    assert_eq!(
        S3Bucket::try_new("192.168.5.4"),
        Err(S3BucketError::DisallowedPattern)
    );
    assert_eq!(
        S3Bucket::try_new("-bucket"),
        Err(S3BucketError::DisallowedPattern)
    );
    assert_eq!(
        S3Bucket::try_new("bucket-"),
        Err(S3BucketError::DisallowedPattern)
    );

    let p = S3Prefix::try_new("  /prod/vault/  ")?;
    assert_eq!(p.as_str(), "prod/vault");
    assert_eq!(p.join_key("keys/gen-1.age"), "prod/vault/keys/gen-1.age");
    let empty_p = S3Prefix::try_new(" / ")?;
    assert!(empty_p.is_empty());
    assert_eq!(empty_p.join_key("keys/gen-1.age"), "keys/gen-1.age");
    assert_eq!(S3Prefix::default().as_str(), "");
    assert_eq!(
        S3Prefix::try_new("a".repeat(S3Prefix::MAX_BYTES + 1)),
        Err(S3PrefixError::TooLong {
            max: S3Prefix::MAX_BYTES,
            actual: S3Prefix::MAX_BYTES + 1,
        })
    );
    assert_eq!(
        S3Prefix::try_new("prod//v1"),
        Err(S3PrefixError::InvalidCharacters)
    );
    assert_eq!(
        S3Prefix::try_new("//prod"),
        Err(S3PrefixError::InvalidCharacters)
    );
    assert_eq!(
        S3Prefix::try_new("prod\\v1"),
        Err(S3PrefixError::InvalidCharacters)
    );
    assert_eq!(
        S3Prefix::try_new("prod?foo=1"),
        Err(S3PrefixError::InvalidCharacters)
    );
    assert_eq!(
        S3Prefix::try_new("prod#frag"),
        Err(S3PrefixError::InvalidCharacters)
    );
    assert_eq!(
        S3Prefix::try_new("prod\nv1"),
        Err(S3PrefixError::InvalidCharacters)
    );
    assert_eq!(
        S3Prefix::try_new("prod/../secret"),
        Err(S3PrefixError::PathTraversal)
    );
    assert_eq!(S3Prefix::try_new("."), Err(S3PrefixError::PathTraversal));
    assert_eq!(
        S3Prefix::try_new("prod/./v1"),
        Err(S3PrefixError::PathTraversal)
    );

    let r = S3Region::try_new("  US-West-004  ")?;
    assert_eq!(r.as_str(), "us-west-004");
    assert_eq!(S3Region::try_new("auto")?.as_str(), "auto");
    assert_eq!(S3Region::try_new("  "), Err(S3RegionError::Empty));
    assert_eq!(
        S3Region::try_new("a".repeat(S3Region::MAX_CHARS + 1)),
        Err(S3RegionError::TooLong {
            max: S3Region::MAX_CHARS,
            actual: S3Region::MAX_CHARS + 1,
        })
    );
    assert_eq!(
        S3Region::try_new("-us-east-1"),
        Err(S3RegionError::InvalidCharacters)
    );
    assert_eq!(
        S3Region::try_new("us_east_1"),
        Err(S3RegionError::InvalidCharacters)
    );
    Ok(())
}

#[test]
fn generation_commitment_roundtrips_hex_and_bytes() -> Result<(), Box<dyn std::error::Error>> {
    let raw_hex = "0123456789abcdef".repeat(4);
    let c = GenerationCommitment::try_new(&raw_hex)?;
    assert_eq!(c.as_hex(), raw_hex);
    let bytes = c.try_as_bytes()?;
    assert_eq!(bytes[0], 0x01);
    assert_eq!(bytes[7], 0xef);
    assert_eq!(GenerationCommitment::try_from_bytes(bytes)?, c);

    assert_eq!(
        GenerationCommitment::try_new("a".repeat(63)),
        Err(GenerationCommitmentError::InvalidLength {
            expected: 64,
            actual: 63,
        })
    );
    assert_eq!(
        GenerationCommitment::try_new("A".repeat(64)),
        Err(GenerationCommitmentError::InvalidHex)
    );
    assert_eq!(
        GenerationCommitment::try_new(format!("sha256:{raw_hex}")),
        Err(GenerationCommitmentError::InvalidHex)
    );
    Ok(())
}

#[test]
fn age_recipient_validates_pq_classical_and_rejects_secret_keys()
-> Result<(), Box<dyn std::error::Error>> {
    let real_classical = "age1pyhcel9ehjhzuztkfgh0aepk8ld627m2403x2qfts9s3dad5gqjscvjkxu";
    let classical = AgeRecipient::try_new(format!("  {real_classical}  "))?;
    assert_eq!(classical.as_str(), real_classical);
    assert!(!classical.is_post_quantum());
    assert!(classical.is_classical());
    assert_eq!(
        classical.require_post_quantum(),
        Err(AgeRecipientError::ClassicalDisallowed)
    );
    assert_eq!(
        AgeRecipient::try_new_pq(real_classical),
        Err(AgeRecipientError::ClassicalDisallowed)
    );

    let pq_str = test_pq_age_recipient(0x42)?;
    assert_eq!(pq_str.len(), 1959);
    let pq = AgeRecipient::try_new_pq(&pq_str)?;
    assert!(pq.is_post_quantum());
    assert!(!pq.is_classical());
    assert!(pq.require_post_quantum().is_ok());

    let mut bad_pq = pq_str.clone();
    bad_pq.pop();
    bad_pq.push(if pq_str.ends_with('q') { 'p' } else { 'q' });
    assert_eq!(
        AgeRecipient::try_new(&bad_pq),
        Err(AgeRecipientError::InvalidRecipient)
    );

    assert_eq!(
        AgeRecipient::try_new("AGE-SECRET-KEY-PQ-1QQQQQQQQQQQQ"),
        Err(AgeRecipientError::SecretKeyInConfig)
    );
    assert_eq!(
        AgeRecipient::try_new("age-secret-key-1qqqqqqqqqqqq"),
        Err(AgeRecipientError::SecretKeyInConfig)
    );
    assert_eq!(AgeRecipient::try_new("   "), Err(AgeRecipientError::Empty));
    assert_eq!(
        AgeRecipient::try_new("Паспорт1234567890"),
        Err(AgeRecipientError::InvalidRecipient)
    );
    assert_eq!(
        AgeRecipient::try_new(real_classical.to_ascii_uppercase()),
        Err(AgeRecipientError::InvalidRecipient)
    );
    let bad_len_pq = test_encode_bech32("age1pq", &[0u8; 32])?;
    assert_eq!(
        AgeRecipient::try_new(&bad_len_pq),
        Err(AgeRecipientError::InvalidRecipient)
    );
    Ok(())
}

#[test]
fn invalid_fixture_prefix_returns_the_parse_error() -> anyhow::Result<()> {
    let Err(error) = test_encode_bech32("", &[0; 32]) else {
        anyhow::bail!("an empty prefix was accepted");
    };
    assert!(error.source().is_some());
    Ok(())
}
