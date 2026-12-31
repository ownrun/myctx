//! What an owner does with a store: make and replace its keys, recover a file, back it up, and check a new place for it.

mod backup;
mod keys;
mod qualify;
mod recovery;

pub use backup::local_store_backup_paths;
pub use keys::{
    FinishedInit, InspectedKey, NewGeneration, NewKeyCheck, RewrappedKey, RewrappedKeys,
    add_generation, finish_init, init_keys, inspect_key, rewrap_keys,
};
pub use myctx_file_encryption::RecoveredBlobInfo;
pub use qualify::{
    LocalQualifyCheck, LocalQualifyReport, S3QualifyReport, qualify_local_store, qualify_s3_store,
};
pub use recovery::{
    RecoverBlobFromFileOptions, RecoverBlobFromStoreOptions, recover_blob_from_file,
    recover_blob_from_store,
};
