mod envelope;
mod lcb2;
mod session;

#[cfg(test)]
mod tests;

pub use envelope::{
    GEN_KEK_COMMITMENT_DOMAIN, GEN_KEK_ENVELOPE_ALGORITHM, GEN_KEK_ENVELOPE_VERSION,
    GenKekEnvelope, MAX_GEN_ENVELOPE_BYTES, ParsedIdentities, StoreKeyRuntime,
    compute_gen_kek_commitment, decrypt_gen_kek_envelope, decrypt_gen_kek_envelope_bootstrap,
    decrypt_gen_kek_envelope_unpinned, encrypt_gen_kek_envelope, verify_gen_kek_commitment,
};
pub use lcb2::{
    AuthenticatedLcb2Footer, LCB2_CHUNK_LOG2, LCB2_FLAGS, LCB2_FOOTER_AAD_BYTES, LCB2_FOOTER_MAGIC,
    LCB2_MAGIC, LCB2_NONCE_BYTES, LCB2_RECORD_AAD_BYTES, LCB2_STREAM_KEY_INFO, LCB2_TAG_BYTES,
    LCB2_VERSION, LCB2_WRAPPED_DEK_AND_HASH_BYTES, Lcb2FooterHeader, Lcb2RangePlan,
    RecoveredBlobInfo, build_record_aad, decrypt_lcb2_bytes, decrypt_lcb2_reader_to_writer,
    decrypt_lcb2_record, derive_lcb2_stream_key, encrypt_lcb2_bytes, encrypt_lcb2_record,
    encrypt_lcb2_record_with_nonce, lcb2_last_record_len, lcb2_num_chunks, open_lcb2_footer,
    open_lcb2_footer_with_lookup, parse_lcb2_footer_header, plan_lcb2_range, seal_lcb2_footer,
    seal_lcb2_footer_with_nonce,
};
pub use session::{
    LCB2_SESSION_DEK_AAD_BYTES, LCB2_SESSION_DEK_AAD_PREFIX, LCB2_WRAPPED_SESSION_DEK_BYTES,
    SHA256_CHECKPOINT_BYTES, SHA256_CHECKPOINT_VERSION, SHA256_SERIALIZED_STATE_BYTES,
    build_session_dek_aad, deserialize_sha256_checkpoint, serialize_sha256_checkpoint,
    unwrap_session_dek, wrap_session_dek, wrap_session_dek_with_nonce,
};
