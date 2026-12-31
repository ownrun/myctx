//! How are bytes kept safely?
//!
//! Never knows: Whose bytes they are.
//!
//! A store keeps files in a folder or in S3. [`StoreRegistry`] opens all stores of a server, from the types of
//! [`options`].
//!
//! - [`LocalPlaintextBlobStore`] keeps files as they are, each under its SHA-256. Only reading a whole file checks it.
//! - [`EncryptedStore`] encrypts them, in a folder or in S3. Each file has the `LCB2` format: its contents are
//!   divided into chunks of 1 MiB, and each chunk is encrypted as one record. A footer at the end has the size
//!   and the SHA-256. Nobody gets a chunk before its record was checked. An encrypted store has numbered keys,
//!   called generations. Each is in a file `keys/gen-<N>.age`, encrypted for the `age` keys in the options. In a
//!   folder, the file `.myctx-store` says which store it is.
//!
//! [`uploads`] saves a large file in parts, also after a restart. [`maintenance`] makes and replaces keys, and gets
//! files back without a server.
//!
//! Keeping files is the task of this crate, so it uses the disk and the network itself. It logs only what it does not
//! return, such as a cleanup that failed or a request that it sends again.

mod backup;
mod blob_store;
mod crypto;
mod encrypted_store;
mod key_files;
mod layout;
mod local_encrypted_store;
mod local_plaintext_store;
pub mod maintenance;
pub mod options;
mod overlap;
mod pinned_dir;
mod qualify;
mod registry;
mod s3;
mod s3_encrypted_store;
pub mod uploads;

pub use backup::local_store_backup_paths;
pub use blob_store::{
    BlobDeleteBatchResult, BlobListEntry, BlobListPage, BlobRangeStream, BlobStore, BlobStoreGc,
};
pub use crypto::{
    LCB2_CHUNK_BYTES, LCB2_FOOTER_BYTES, LCB2_FULL_RECORD_BYTES, VerifiedBlobReport,
    lcb2_ciphertext_len,
};
pub use encrypted_store::EncryptedStore;
pub use key_files::OpenStoreError;
pub use layout::LocalStoreError;
pub use local_encrypted_store::{LocalEncryptedBlobStore, LocalEncryptedGcStore, TmpSweepStats};
pub use local_plaintext_store::LocalPlaintextBlobStore;
pub use overlap::{OverlapError, refuse_overlapping_stores};
pub use qualify::{
    LocalQualifyCheck, LocalQualifyReport, S3QualifyReport, qualify_local_store, qualify_s3_store,
};
pub use registry::{OpenRegistryError, StoreRegistry};
pub use s3_encrypted_store::{S3EncryptedBlobStore, S3EncryptedGcStore};
