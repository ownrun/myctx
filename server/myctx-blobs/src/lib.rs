//! How are bytes kept safely?
//!
//! Never knows: Whose bytes they are.
//!
//! Standalone-oriented encrypted blob storage engine.
//!
//! `myctx-blobs` stores opaque blobs on a hardened POSIX local disk (content-addressed or
//! PQ-`age` + `LCB2` streaming-encrypted) or in S3-compatible object storage via a lightweight
//! SigV4 client.
//!
//! Design boundary (keep it so the crate can later be extracted and published as an independent
//! open-source crate):
//! - Zero `unsafe` code.
//! - Zero `axum`/`sqlx`/database coupling and no HTTP server framework in normal builds. `deny.toml`
//!   rejects `sqlx` and `myctx-core`. It cannot check that `axum` stays behind the `test-util`
//!   feature, which the mock S3 server needs.
//! - Depends only on the leaf `myctx-types` and `myctx-keyfiles` crates; never on `myctx-core`,
//!   `myctx-config` or any app/HTTP crate. The caller turns its settings into the types of [`options`].
//! - Public types and errors stay app-agnostic: no RLS, user, session, or MCP concepts, and no
//!   app-specific error mapping (callers map errors at their own boundary).

pub mod blob_store;
pub mod crypto;
pub mod encrypted_store;
mod layout;
pub mod lcb2_codec;
#[cfg(unix)]
pub mod local_encrypted_store;
#[cfg(unix)]
pub mod maintenance;
#[cfg(any(test, feature = "test-util"))]
pub mod mock_s3;
pub mod options;
pub mod registry;
pub mod s3;
pub mod s3_store;
pub mod safe_fs;
#[cfg(any(test, feature = "test-util"))]
pub mod test_helpers;
pub mod uploads;

pub use blob_store::{
    BlobRangeStream, BlobStore, BlobStoreGc, LocalPlaintextBlobStore, encode_hex_lower,
};
pub use crypto::{
    AuthenticatedLcb2Footer, GEN_KEK_COMMITMENT_DOMAIN, GEN_KEK_ENVELOPE_ALGORITHM,
    GEN_KEK_ENVELOPE_VERSION, GenKekEnvelope, LCB2_CHUNK_LOG2, LCB2_FLAGS, LCB2_FOOTER_AAD_BYTES,
    LCB2_FOOTER_MAGIC, LCB2_MAGIC, LCB2_NONCE_BYTES, LCB2_RECORD_AAD_BYTES, LCB2_STREAM_KEY_INFO,
    LCB2_TAG_BYTES, LCB2_VERSION, LCB2_WRAPPED_DEK_AND_HASH_BYTES, Lcb2FooterHeader, Lcb2RangePlan,
    MAX_GEN_ENVELOPE_BYTES, RecoveredBlobInfo, StoreKeyRuntime, compute_gen_kek_commitment,
    decrypt_gen_kek_envelope, decrypt_gen_kek_envelope_bootstrap,
    decrypt_gen_kek_envelope_unpinned, decrypt_lcb2_bytes, decrypt_lcb2_reader_to_writer,
    decrypt_lcb2_record, encrypt_gen_kek_envelope, encrypt_lcb2_bytes, lcb2_last_record_len,
    lcb2_num_chunks, open_lcb2_footer_with_lookup, parse_lcb2_footer_header, plan_lcb2_range,
    wrap_session_dek,
};
pub use encrypted_store::{
    EncryptedStore, EnvelopeVersion, KeyEnvelopeBackend, ListedGenerations, S3KeyEnvelopeBackend,
    VersionedEnvelope, parse_gen_envelope_filename,
};
#[cfg(unix)]
pub use layout::local_store_backup_paths;
pub use lcb2_codec::{
    Lcb2EncryptedStreamSummary, Lcb2StreamEncryptor, VerifiedBlobReport, build_lcb2_decrypt_stream,
    encrypt_lcb2_stream_to_writer, open_runtime_from_envelope_backend,
    validate_authenticated_footer, verify_lcb2_blob_with_footer,
};
#[cfg(unix)]
pub use local_encrypted_store::{
    LOCAL_MARKER_FORMAT, LOCAL_MARKER_VERSION, LocalEncryptedBlobStore, LocalEncryptedDirs,
    LocalEncryptedGcStore, LocalInspectResult, LocalKeyEnvelopeBackend, LocalQualifyCheck,
    LocalQualifyReport, LocalRecoverResult, LocalStoreMarker, TmpSweepStats,
    init_local_encrypted_store, inspect_local_encrypted_store,
    open_local_key_envelope_backend_for_maintenance, read_and_validate_marker,
    read_marker_from_dir, recover_existing_local_encrypted_store,
    run_local_filesystem_qualification,
};
#[cfg(any(test, feature = "test-util"))]
pub use mock_s3::{DEFAULT_MOCK_MIN_PART_BYTES, MockS3Server};
pub use myctx_types::blob::BlobError;
pub use options::{
    EncryptedStoreOptions, EncryptionOptions, KeyLocation, KeySetupOptions, LocalEncryptedOptions,
    MaintenanceOptions, PinnedGeneration, RecipientPolicy, S3Connection, S3Credentials, S3SseMode,
    S3StoreOptions, StoreOptions,
};
pub use registry::StoreRegistry;
pub use s3::{
    CompleteMultipartOutput, CompletedPart, ContentRangeHeader, DeleteObjectError,
    DeleteObjectsOutput, GetObjectOutput, HeadObjectOutput, ListObjectsV2Output,
    MAX_DELETE_OBJECTS_BATCH, PutCondition, PutObjectOutput, S3Client, S3Error, S3ListedObject,
    S3QualificationReport, normalize_etag, run_s3_provider_qualification,
};
pub use s3_store::{S3EncryptedBlobStore, S3EncryptedGcStore};
pub use safe_fs::{
    DirIdentity, OpenedOrCreatedRootDir, PublishMethod, SafeDir, SafeEntryGuard,
    checked_metadata_effective_timestamp, checked_stat_effective_timestamp,
    create_root_dir_0700_and_sync_parent, invalid_timestamp_sentinel,
    open_or_create_root_dir_and_sync_parent, sync_fd, validate_local_store_dirfd_overlaps,
    validate_opened_local_store_dirfd_overlaps, validate_pre_create_local_store_dirfd_overlaps,
    validate_single_component,
};
