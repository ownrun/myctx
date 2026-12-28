use std::path::Path;

use anyhow::Result;
use myctx_blobs::test_helpers::local_enc_store_toml_block;
use myctx_config::Config;
use myctx_keyfiles::AgeRecipient;
use myctx_types::{GenerationCommitment, StoreId};
use uuid::Uuid;

use super::verify::validate_referenced_store_uris;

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
