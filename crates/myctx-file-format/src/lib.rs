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

mod encryptor;
mod key_file;
mod lcb2;
mod lcb2_stream;
mod upload_state;

pub use encryptor::Encryptor;
pub use key_file::{
    KeyFileContents, KeyFileError, MAX_KEY_FILE_BYTES, MAX_STORE_RECIPIENTS, RecipientPolicy,
    RecoveryKey, StoreKeys, VerifiedKey, inspect_key_file,
};
pub use lcb2::{
    AuthenticatedLcb2Footer, FileKey, LCB2_CHUNK_BYTES, LCB2_FOOTER_BYTES, LCB2_FULL_RECORD_BYTES,
    LCB2_RECORD_OVERHEAD_BYTES, Lcb2RangePlan, RecoveredBlobInfo, decrypt_lcb2_bytes,
    decrypt_lcb2_reader_to_writer, encrypt_lcb2_bytes, lcb2_ciphertext_len, open_lcb2_footer,
    plan_lcb2_range,
};
pub use lcb2_stream::{
    Lcb2StreamEncryptor, VerifiedBlobReport, build_lcb2_decrypt_stream,
    encrypt_lcb2_stream_to_writer, verify_lcb2_blob_with_footer,
};
pub use upload_state::{
    CheckpointError, SHA256_CHECKPOINT_BYTES, deserialize_sha256_checkpoint,
    serialize_sha256_checkpoint, unwrap_file_key, wrap_file_key,
};
