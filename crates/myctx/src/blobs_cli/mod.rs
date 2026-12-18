mod backup_manifest;
mod keys;
mod recover;
mod verify;

#[cfg(test)]
mod tests;

pub use backup_manifest::{
    BackupLocalStoreEntry, BackupManifest, build_backup_manifest, build_backup_manifest_with_env,
    escape_restic_pattern,
};
pub use keys::{
    DEFAULT_ROTATE_GEN_CONCURRENCY, DrainUploadsReport, KeysInitOutcome, KeysInspectOutcome,
    KeysRecoverExistingOutcome, KeysRewrapOutcome, KeysRotateGenInitOutcome,
    MAX_ROTATE_GEN_CONCURRENCY, RewrappedGenSummary, RotateGenFailure, RotateGenReencryptOptions,
    RotateGenReencryptReport, lookup_optional_identities_from_env,
    open_encrypted_store_from_cli_bundle, render_encryption_toml_snippet, run_keys_drain_uploads,
    run_keys_init_encrypted, run_keys_init_recover_existing, run_keys_inspect,
    run_keys_rewrap_encrypted, run_keys_rewrap_encrypted_with_parsed_identities,
    run_keys_rotate_gen_init_encrypted, run_keys_rotate_gen_reencrypt_encrypted,
};
pub use recover::{
    RecoverBlobFromStoreOptions, RecoverBlobOfflineOptions, run_recover_blob_from_store,
    run_recover_blob_offline,
};
pub use verify::{
    VerifyBlobFailure, VerifyBlobsOptions, VerifyBlobsReport, run_verify_blobs_encrypted,
    validate_all_referenced_encrypted_stores, validate_referenced_store_uris,
};
