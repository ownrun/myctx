mod key_file;
mod lcb2;
mod lcb2_stream;
mod upload_state;

pub use key_file::{GenerationKey, KeyFileContents, KeyFileError, MAX_KEY_FILE_BYTES, StoreKeys};
pub use lcb2::{
    AuthenticatedLcb2Footer, FileKey, LCB2_CHUNK_BYTES, LCB2_FOOTER_BYTES, LCB2_FULL_RECORD_BYTES,
    Lcb2RangePlan, RecoveredBlobInfo, decrypt_lcb2_reader_to_writer, encrypt_lcb2_bytes,
    lcb2_ciphertext_len, plan_lcb2_range,
};
pub(crate) use lcb2::{LCB2_RECORD_OVERHEAD_BYTES, RecordSealer, open_lcb2_footer};
pub use lcb2_stream::VerifiedBlobReport;
pub(crate) use lcb2_stream::{
    Lcb2StreamEncryptor, build_lcb2_decrypt_stream, decrypt_small_lcb2_to_range_stream,
    encrypt_lcb2_stream_to_writer, open_and_validate_lcb2_footer, verify_lcb2_blob_with_footer,
};
pub use upload_state::{CheckpointError, wrap_file_key};
pub(crate) use upload_state::{
    SHA256_CHECKPOINT_BYTES, deserialize_sha256_checkpoint, serialize_sha256_checkpoint,
    unwrap_file_key,
};
