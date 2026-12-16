//! Standalone-oriented encrypted blob storage engine.
//!
//! `lifecontext-blobs` stores opaque blobs on a hardened POSIX local disk (content-addressed or
//! PQ-`age` + `LCB2` streaming-encrypted) or in S3-compatible object storage via a lightweight
//! SigV4 client.
//!
//! Design boundary (keep it so the crate can later be extracted and published as an independent
//! open-source crate):
//! - Zero `unsafe` code.
//! - Zero `axum`/`sqlx`/database coupling and no HTTP server framework in normal builds; CI enforces
//!   this with a `cargo tree` forbidden-dependency check (`axum` is allowed only behind the
//!   `test-util` feature for the mock S3 server).
//! - Depends only on the leaf `lifecontext-types` and `lifecontext-config` crates; never on
//!   `lifecontext-core` or any app/HTTP crate.
//! - Public types and errors stay app-agnostic: no RLS, user, session, or MCP concepts, and no
//!   app-specific error mapping (callers map errors at their own boundary).

pub mod blob_store;
pub mod crypto;
pub mod encrypted_store;
pub mod lcb2_codec;
#[cfg(unix)]
pub mod local_encrypted_store;
#[cfg(any(test, feature = "test-util"))]
pub mod mock_s3;
pub mod registry;
pub mod s3;
pub mod s3_store;
pub mod safe_fs;
#[cfg(any(test, feature = "test-util"))]
pub mod test_helpers;

pub use blob_store::{
    BlobRangeStream, BlobStore, BlobStoreAdmin, LocalFsBlobStore, encode_hex_lower,
};
pub use crypto::{
    AuthenticatedLcb2Footer, GEN_KEK_COMMITMENT_DOMAIN, GEN_KEK_ENVELOPE_ALGORITHM,
    GEN_KEK_ENVELOPE_VERSION, GenKekEnvelope, LCB2_CHUNK_LOG2, LCB2_FLAGS, LCB2_FOOTER_AAD_BYTES,
    LCB2_FOOTER_MAGIC, LCB2_MAGIC, LCB2_NONCE_BYTES, LCB2_RECORD_AAD_BYTES,
    LCB2_SESSION_DEK_AAD_BYTES, LCB2_SESSION_DEK_AAD_PREFIX, LCB2_STREAM_KEY_INFO, LCB2_TAG_BYTES,
    LCB2_VERSION, LCB2_WRAPPED_DEK_AND_HASH_BYTES, LCB2_WRAPPED_SESSION_DEK_BYTES,
    Lcb2FooterHeader, Lcb2RangePlan, MAX_GEN_ENVELOPE_BYTES, ParsedIdentities, RecoveredBlobInfo,
    SHA256_CHECKPOINT_BYTES, SHA256_CHECKPOINT_VERSION, SHA256_SERIALIZED_STATE_BYTES,
    StoreKeyRuntime, build_record_aad, build_session_dek_aad, compute_gen_kek_commitment,
    decrypt_gen_kek_envelope, decrypt_gen_kek_envelope_bootstrap,
    decrypt_gen_kek_envelope_unpinned, decrypt_lcb2_bytes, decrypt_lcb2_reader_to_writer,
    decrypt_lcb2_record, derive_lcb2_stream_key, deserialize_sha256_checkpoint,
    encrypt_gen_kek_envelope, encrypt_lcb2_bytes, encrypt_lcb2_record,
    encrypt_lcb2_record_with_nonce, lcb2_last_record_len, lcb2_num_chunks, open_lcb2_footer,
    open_lcb2_footer_with_lookup, parse_lcb2_footer_header, plan_lcb2_range, seal_lcb2_footer,
    seal_lcb2_footer_with_nonce, serialize_sha256_checkpoint, unwrap_session_dek,
    verify_gen_kek_commitment, wrap_session_dek, wrap_session_dek_with_nonce,
};
pub use encrypted_store::{
    EncryptedStore, EnvelopeVersion, KeyEnvelopeBackend, ListedGenerations, S3KeyEnvelopeBackend,
    VersionedEnvelope, parse_gen_envelope_filename,
};
pub use lcb2_codec::{
    Lcb2EncryptedStreamSummary, Lcb2StreamEncryptor, VerifiedBlobReport, build_lcb2_decrypt_stream,
    encrypt_lcb2_stream_to_writer, open_runtime_from_envelope_backend,
    validate_authenticated_footer, verify_lcb2_blob_with_footer,
};
pub use lifecontext_types::blob::BlobError;
#[cfg(unix)]
pub use local_encrypted_store::{
    LOCAL_MARKER_FORMAT, LOCAL_MARKER_VERSION, LocalEncryptedAdminStore, LocalEncryptedBlobStore,
    LocalInspectResult, LocalKeyEnvelopeBackend, LocalQualifyCheck, LocalQualifyReport,
    LocalRecoverResult, LocalStoreMarker, TmpSweepStats, init_local_encrypted_store,
    inspect_local_encrypted_store, open_local_key_envelope_backend_for_maintenance,
    read_and_validate_marker, read_marker_from_dir, recover_existing_local_encrypted_store,
    run_local_filesystem_qualification,
};
#[cfg(any(test, feature = "test-util"))]
pub use mock_s3::{DEFAULT_MOCK_MIN_PART_BYTES, MockS3Server};
pub use registry::StoreRegistry;
pub use s3::{
    CompleteMultipartOutput, CompletedPart, ContentRangeHeader, DeleteObjectError,
    DeleteObjectsOutput, GetObjectOutput, HeadObjectOutput, ListObjectsV2Output,
    MAX_DELETE_OBJECTS_BATCH, PutCondition, PutObjectOutput, S3Client, S3Error, S3ListedObject,
    S3QualificationReport, normalize_etag, run_s3_provider_qualification,
};
pub use s3_store::{S3AdminStore, S3BlobStore};
pub use safe_fs::{
    DEFAULT_LOCK_TIMEOUT, DirIdentity, MAINTENANCE_LOCK_FILE, OpenedOrCreatedRootDir,
    PublishMethod, SafeDir, SafeEntryGuard, StoreLockGuard, StoreLockHandle, StoreLockMode,
    WeakStoreLock, acquire_store_lock, check_local_cas_no_encrypted_artifacts,
    check_local_encrypted_no_cas_artifacts, checked_metadata_effective_timestamp,
    checked_stat_effective_timestamp, create_root_dir_0700_and_sync_parent,
    invalid_timestamp_sentinel, open_or_create_root_dir_and_sync_parent, sync_fd,
    try_acquire_shared_store_lock_sync, validate_local_store_dirfd_overlaps,
    validate_opened_local_store_dirfd_overlaps, validate_pre_create_local_store_dirfd_overlaps,
    validate_single_component,
};
