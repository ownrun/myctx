use std::path::Path;

use anyhow::Result;
use myctx_age_keys::AgeRecipient;
use myctx_config::{
    Config, DEFAULT_S3_CONNECT_TIMEOUT, DEFAULT_S3_PROVIDER_MAX_OBJECT_BYTES,
    DEFAULT_S3_PROVIDER_MAX_PART_BYTES, DEFAULT_S3_REQUEST_TIMEOUT, EncryptionMode,
    GenerationConfig, RecipientPolicy, S3SseMode, S3StoreConfig, StoreEncryptionConfig,
};
use myctx_test_stores::{local_enc_store_toml_block, test_s3_credentials};
use myctx_types::{GenerationCommitment, GenerationId, S3Bucket, S3Prefix, S3Region, StoreId};
use uuid::Uuid;

use super::verify::validate_referenced_store_uris;

pub(super) fn test_s3_store_cfg(
    endpoint: String,
    bucket: &str,
    prefix: &str,
    store_id: StoreId,
    commitment: GenerationCommitment,
    recipient: AgeRecipient,
) -> Result<S3StoreConfig> {
    Ok(S3StoreConfig {
        endpoint: endpoint.parse()?,
        credentials: Some(test_s3_credentials("AKIA_TEST", "SECRET_TEST")),
        region: S3Region::try_new("auto")?,
        bucket: S3Bucket::try_new(bucket)?,
        prefix: S3Prefix::try_new(prefix)?,
        path_style: true,
        allow_insecure_http: true,
        upload_cutoff_bytes: None,
        chunks_per_part: None,
        provider_max_part_bytes: DEFAULT_S3_PROVIDER_MAX_PART_BYTES,
        provider_max_object_bytes: DEFAULT_S3_PROVIDER_MAX_OBJECT_BYTES,
        sse: S3SseMode::None,
        request_timeout: DEFAULT_S3_REQUEST_TIMEOUT,
        connect_timeout: DEFAULT_S3_CONNECT_TIMEOUT,
        encryption: StoreEncryptionConfig {
            mode: EncryptionMode::Encrypted,
            store_id: Some(store_id),
            recipient_policy: RecipientPolicy::PqRequired,
            active_gen: Some(GenerationId::FIRST),
            min_next_gen: Some(2),
            generations: vec![GenerationConfig {
                id: GenerationId::FIRST,
                commitment,
            }],
            recipients: vec![recipient],
        },
    })
}

#[test]
fn validate_referenced_store_uris_rejects_unconfigured_and_malformed_stores() -> Result<()> {
    let id1 = age::pq::Identity::generate();
    let recipient = AgeRecipient::try_new_pq(id1.to_public().to_string())?;
    let store_id = StoreId::now_v7();
    let commit = GenerationCommitment::try_new("a".repeat(64))?;
    let encrypted_store = local_enc_store_toml_block(
        "local_enc",
        Path::new("/tmp/lc-val-uris-enc"),
        store_id,
        &commit,
        &recipient,
    );
    let toml = format!(
        "[files]\ndefault_store = \"local_enc\"\n\n\
         [files.stores.local]\ntype = \"local\"\nblob_dir = \"/tmp/lc-val-uris-cas\"\n\n{encrypted_store}"
    );
    let files = Config::from_toml_files_only(&toml)?;

    let blob1 = Uuid::now_v7();
    let blob2 = Uuid::now_v7();
    validate_referenced_store_uris(&files, &[format!("store:local_enc/v1/{blob1}")])?;

    // Unconfigured / renamed store AND plaintext store referenced via store:* both fail closed.
    let Err(unconf_err) = validate_referenced_store_uris(
        &files,
        &[
            format!("store:local_enc/v1/{blob1}"),
            format!("store:old_renamed/v1/{blob2}"),
            format!("store:local/v1/{blob2}"),
        ],
    ) else {
        anyhow::bail!("unconfigured or non-encrypted store references must fail closed");
    };
    let msg = format!("{unconf_err:#}");
    assert!(msg.contains("old_renamed"), "expected old_renamed in {msg}");
    assert!(msg.contains("local"), "expected local in {msg}");

    // Malformed store:* URI fails closed.
    let Err(bad_err) = validate_referenced_store_uris(&files, &["store:broken/not-v1".to_string()])
    else {
        anyhow::bail!("malformed store:* URI must fail closed");
    };
    assert!(
        format!("{bad_err:#}").contains("malformed"),
        "expected malformed diagnostic, got: {bad_err:#}"
    );
    Ok(())
}
