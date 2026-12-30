mod envelope;
pub(crate) mod lcb2;
mod session;

#[cfg(test)]
mod tests;

pub(crate) use envelope::verify_gen_kek_commitment;
pub use envelope::{
    GenKekEnvelope, GenerationKey, KeyFileError, MAX_GEN_ENVELOPE_BYTES, StoreKeyRuntime,
    compute_gen_kek_commitment, decrypt_gen_kek_envelope, decrypt_gen_kek_envelope_bootstrap,
    decrypt_gen_kek_envelope_unpinned, encrypt_gen_kek_envelope,
};
pub use lcb2::{
    AuthenticatedLcb2Footer, FileKey, Lcb2RangePlan, RecoveredBlobInfo, StreamKey,
    decrypt_lcb2_bytes, decrypt_lcb2_reader_to_writer, decrypt_lcb2_record, encrypt_lcb2_bytes,
    plan_lcb2_range,
};
pub(crate) use lcb2::{
    build_record_aad, derive_lcb2_stream_key, encrypt_lcb2_record, open_lcb2_footer,
    seal_lcb2_footer,
};
pub use session::{CheckpointError, wrap_session_dek};
pub(crate) use session::{
    SHA256_CHECKPOINT_BYTES, deserialize_sha256_checkpoint, serialize_sha256_checkpoint,
    unwrap_session_dek,
};
