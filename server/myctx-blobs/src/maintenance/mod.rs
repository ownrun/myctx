//! The care for the keys of an encrypted store: create, inspect, re-wrap and rotate them, and recover a file.

mod keys;
mod recover;
#[cfg(test)]
mod tests;

pub use keys::{
    KeysInitOutcome, KeysInspectOutcome, KeysRecoverExistingOutcome, KeysRewrapOutcome,
    RewrappedGenSummary, open_encrypted_store_from_cli_bundle, run_keys_init_encrypted,
    run_keys_init_recover_existing, run_keys_inspect, run_keys_rewrap_encrypted,
    run_keys_rotate_gen_init_encrypted,
};
pub use recover::{
    RecoverBlobFromStoreOptions, RecoverBlobOfflineOptions, run_recover_blob_from_store,
    run_recover_blob_offline,
};
