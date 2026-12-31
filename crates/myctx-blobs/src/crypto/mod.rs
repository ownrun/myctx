mod key_file;
mod lcb2;
mod lcb2_stream;
mod upload_state;

pub use key_file::{GenerationKey, KeyFileContents, KeyFileError, MAX_KEY_FILE_BYTES, StoreKeys};
pub use lcb2::{
    AuthenticatedLcb2Footer, FileKey, Lcb2RangePlan, RecoveredBlobInfo, StreamKey,
    decrypt_lcb2_bytes, decrypt_lcb2_reader_to_writer, decrypt_lcb2_record, encrypt_lcb2_bytes,
    plan_lcb2_range,
};
pub(crate) use lcb2::{
    build_record_aad, derive_lcb2_stream_key, encrypt_lcb2_record, open_lcb2_footer,
    seal_lcb2_footer,
};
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
