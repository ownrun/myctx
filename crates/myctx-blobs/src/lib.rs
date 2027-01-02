//! How are bytes kept safely?
//!
//! Never knows: Whose bytes they are.
//!
//! A store keeps files in a folder or in S3. [`StoreRegistry`] opens all stores of a server, from the types of
//! [`options`].
//!
//! - [`LocalPlaintextBlobStore`] keeps files as they are, each under its SHA-256. Only reading a whole file checks it.
//! - [`EncryptedStore`] encrypts them, in a folder or in S3, in the format of `myctx-file-encryption`. Such a store has
//!   numbered keys, called generations. Each is in a file `keys/gen-<N>.age`, encrypted for the `age` keys in the
//!   options. In a folder, the file `.myctx-store` says which store it is.
//!
//! [`multipart_uploads`] saves a large file in parts, also after a restart. [`maintenance`] makes and replaces keys, and gets
//! files back without a server.
//!
//! Keeping files is the task of this crate, so it uses the disk, and S3 through `myctx-s3`. It logs only what it
//! does not return, such as a cleanup that failed.

mod blob_store;
mod copy;
mod encrypted_store;
pub mod gc;
mod local_folder;
mod local_plaintext_store;
pub mod maintenance;
pub mod options;
mod store_registry;
mod sweep;

pub use blob_store::{
    BlobDeleteBatchResult, BlobListEntry, BlobListPage, BlobRangeStream, BlobStore, BlobStoreGc,
};
pub use copy::{CopyError, copy_file, read_back, save_copy};
pub use encrypted_store::key_files::OpenStoreError;
pub use encrypted_store::local::{LocalEncryptedBlobStore, LocalEncryptedGcStore, TmpSweepStats};
pub use encrypted_store::s3::{S3EncryptedBlobStore, S3EncryptedGcStore, UploadCleanupError};
pub use encrypted_store::{EncryptedStore, multipart_uploads};
pub use local_folder::layout::LocalStoreError;
pub use local_folder::overlap::{OverlapError, refuse_overlapping_stores};
pub use local_plaintext_store::LocalPlaintextBlobStore;
pub use myctx_file_encryption::{
    EncryptedFileInfo, LCB2_FULL_RECORD_BYTES, LCB2_MAX_PLAINTEXT_BYTES, lcb2_ciphertext_len,
};
pub use store_registry::{OpenRegistryError, StoreRegistry};
pub use sweep::{SweepError, SweepStats, sweep_unused};
