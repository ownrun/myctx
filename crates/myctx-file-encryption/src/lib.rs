//! How is a file encrypted, so that it can be read in parts?
//!
//! Never knows: Where the file is, who may read it, or the settings.
//!
//! The `LCB2` format divides the contents into chunks of 1 MiB and encrypts each as one record, with a key that is
//! derived from the key of the file, a [`FileKey`]. A footer at the end has the SHA-256 and that key, encrypted with a key
//! of the store, and the size, which is not encrypted but protected against changes. A store has several such keys over
//! time, each in a key file that is encrypted for `age` keys, see [`KeyFileContents`]. An upload in parts keeps
//! its [`FileKey`] and the unfinished SHA-256 between two requests.
//!
//! Only a key that was checked can encrypt a file, a [`VerifiedKey`]. It knows its store and its generation, so the file
//! cannot name others. Nobody gets a chunk before its record was checked. No byte of the formats may change,
//! because then nobody could read the files that exist.
//!
//! It uses neither the network nor files, and it does not log. It reads from and writes to what the caller has opened. No
//! error or `Debug` shows a key.

mod byte_ranges;
mod chunk_records;
mod decrypt_file;
mod encrypt_file;
mod error;
#[cfg(test)]
mod fixed_values;
mod footer;
mod sizes;
mod store_keys;
mod upload_state;

pub use byte_ranges::{Lcb2RangePlan, plan_lcb2_range};
pub use chunk_records::FileKey;
pub use decrypt_file::{
    RecoveredBlobInfo, VerifiedBlobReport, build_lcb2_decrypt_stream, decrypt_lcb2_bytes,
    decrypt_lcb2_reader_to_writer, verify_lcb2_blob_with_footer,
};
pub use encrypt_file::{
    Lcb2Encryptor, LimitedLcb2Encryptor, encrypt_lcb2_bytes, encrypt_lcb2_stream_to_writer,
};
pub use footer::{AuthenticatedLcb2Footer, open_lcb2_footer};
pub use sizes::{
    LCB2_CHUNK_BYTES, LCB2_FOOTER_BYTES, LCB2_FULL_RECORD_BYTES, lcb2_chunks, lcb2_ciphertext_len,
};
pub use store_keys::{
    KeyFileContents, KeyFileError, MAX_KEY_FILE_BYTES, MAX_STORE_RECIPIENTS, RecipientPolicy,
    RecoveryKey, StoreKeys, VerifiedKey, inspect_key_file,
};
pub use upload_state::{
    CheckpointError, SHA256_CHECKPOINT_BYTES, deserialize_sha256_checkpoint,
    serialize_sha256_checkpoint, unwrap_file_key, wrap_file_key,
};
