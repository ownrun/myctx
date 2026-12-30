mod envelope;
mod lcb2;
mod session;

#[cfg(test)]
mod tests;

pub(crate) use envelope::verify_gen_kek_commitment;
pub use envelope::{
    GEN_KEK_COMMITMENT_DOMAIN, GEN_KEK_ENVELOPE_ALGORITHM, GEN_KEK_ENVELOPE_VERSION,
    GenKekEnvelope, GenerationKey, MAX_GEN_ENVELOPE_BYTES, StoreKeyRuntime,
    compute_gen_kek_commitment, decrypt_gen_kek_envelope, decrypt_gen_kek_envelope_bootstrap,
    decrypt_gen_kek_envelope_unpinned, encrypt_gen_kek_envelope,
};
pub use lcb2::{
    AuthenticatedLcb2Footer, FileKey, LCB2_CHUNK_LOG2, LCB2_FLAGS, LCB2_FOOTER_AAD_BYTES,
    LCB2_FOOTER_MAGIC, LCB2_MAGIC, LCB2_NONCE_BYTES, LCB2_RECORD_AAD_BYTES, LCB2_STREAM_KEY_INFO,
    LCB2_TAG_BYTES, LCB2_VERSION, LCB2_WRAPPED_DEK_AND_HASH_BYTES, Lcb2FooterHeader, Lcb2RangePlan,
    RecoveredBlobInfo, StreamKey, decrypt_lcb2_bytes, decrypt_lcb2_reader_to_writer,
    decrypt_lcb2_record, encrypt_lcb2_bytes, lcb2_last_record_len, lcb2_num_chunks,
    open_lcb2_footer_with_lookup, parse_lcb2_footer_header, plan_lcb2_range,
};
pub(crate) use lcb2::{
    build_record_aad, derive_lcb2_stream_key, encrypt_lcb2_record, open_lcb2_footer,
    seal_lcb2_footer,
};
pub use session::wrap_session_dek;
pub(crate) use session::{
    SHA256_CHECKPOINT_BYTES, deserialize_sha256_checkpoint, serialize_sha256_checkpoint,
    unwrap_session_dek,
};
