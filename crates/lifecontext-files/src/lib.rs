pub mod capability;
pub mod gc;
pub mod migrate;
pub mod multipart;
pub mod routes;
pub mod security;
pub mod upload;

pub use capability::{InMemoryCapabilityStore, generate_nonce_128, generate_token_256};
pub use gc::{
    GC_GRACE_PERIOD, GcBlobsOptions, GcBlobsReport, GcStats, StoreGcReport,
    assert_db_owner_context, min_safe_gc_grace_period, run_gc_blobs, run_gc_blobs_with_options,
    sweep_unreferenced_blobs, sweep_unreferenced_blobs_with_options,
};
#[cfg(unix)]
pub use lifecontext_blobs::local_encrypted_store;
pub use lifecontext_blobs::{
    AuthenticatedLcb2Footer, BlobError, BlobRangeStream, BlobStore, BlobStoreAdmin,
    CompleteMultipartOutput, CompletedPart, ContentRangeHeader, DEFAULT_LOCK_TIMEOUT,
    DeleteObjectError, DeleteObjectsOutput, DirIdentity, EncryptedStore, EnvelopeVersion,
    GEN_KEK_COMMITMENT_DOMAIN, GEN_KEK_ENVELOPE_ALGORITHM, GEN_KEK_ENVELOPE_VERSION,
    GenKekEnvelope, GetObjectOutput, HeadObjectOutput, KeyEnvelopeBackend, LCB2_CHUNK_LOG2,
    LCB2_FLAGS, LCB2_FOOTER_AAD_BYTES, LCB2_FOOTER_MAGIC, LCB2_MAGIC, LCB2_NONCE_BYTES,
    LCB2_RECORD_AAD_BYTES, LCB2_SESSION_DEK_AAD_BYTES, LCB2_SESSION_DEK_AAD_PREFIX,
    LCB2_STREAM_KEY_INFO, LCB2_TAG_BYTES, LCB2_VERSION, LCB2_WRAPPED_DEK_AND_HASH_BYTES,
    LCB2_WRAPPED_SESSION_DEK_BYTES, Lcb2EncryptedStreamSummary, Lcb2FooterHeader, Lcb2RangePlan,
    Lcb2StreamEncryptor, ListObjectsV2Output, ListedGenerations, LocalFsBlobStore,
    MAINTENANCE_LOCK_FILE, MAX_DELETE_OBJECTS_BATCH, MAX_GEN_ENVELOPE_BYTES,
    OpenedOrCreatedRootDir, ParsedIdentities, PublishMethod, PutCondition, PutObjectOutput,
    RecoveredBlobInfo, S3AdminStore, S3BlobStore, S3Client, S3Error, S3KeyEnvelopeBackend,
    S3ListedObject, S3QualificationReport, SHA256_CHECKPOINT_BYTES, SHA256_CHECKPOINT_VERSION,
    SHA256_SERIALIZED_STATE_BYTES, SafeDir, SafeEntryGuard, SafeTempFileGuard, StoreKeyRuntime,
    StoreLockGuard, StoreLockHandle, StoreLockMode, StoreRegistry, VerifiedBlobReport,
    VersionedEnvelope, WeakStoreLock, acquire_store_lock, blob_store, build_lcb2_decrypt_stream,
    build_record_aad, build_session_dek_aad, check_local_cas_no_encrypted_artifacts,
    check_local_encrypted_no_cas_artifacts, checked_metadata_effective_timestamp,
    checked_stat_effective_timestamp, compute_gen_kek_commitment,
    create_root_dir_0700_and_sync_parent, crypto, decrypt_gen_kek_envelope,
    decrypt_gen_kek_envelope_bootstrap, decrypt_gen_kek_envelope_unpinned, decrypt_lcb2_bytes,
    decrypt_lcb2_reader_to_writer, decrypt_lcb2_record, derive_lcb2_stream_key,
    deserialize_sha256_checkpoint, encode_hex_lower, encrypt_gen_kek_envelope, encrypt_lcb2_bytes,
    encrypt_lcb2_record, encrypt_lcb2_record_with_nonce, encrypt_lcb2_stream_to_writer,
    encrypted_store, invalid_timestamp_sentinel, lcb2_codec, lcb2_last_record_len, lcb2_num_chunks,
    normalize_etag, open_lcb2_footer, open_lcb2_footer_with_lookup,
    open_or_create_root_dir_and_sync_parent, open_runtime_from_envelope_backend,
    parse_gen_envelope_filename, parse_lcb2_footer_header, plan_lcb2_range, registry,
    run_s3_provider_qualification, s3, s3_store, safe_fs, seal_lcb2_footer,
    seal_lcb2_footer_with_nonce, serialize_sha256_checkpoint, sync_fd,
    try_acquire_shared_store_lock_sync, unwrap_session_dek, validate_authenticated_footer,
    validate_local_store_dirfd_overlaps, validate_opened_local_store_dirfd_overlaps,
    validate_pre_create_local_store_dirfd_overlaps, validate_single_component,
    verify_gen_kek_commitment, verify_lcb2_blob_with_footer, wrap_session_dek,
    wrap_session_dek_with_nonce,
};
#[cfg(any(test, feature = "test-util"))]
pub use lifecontext_blobs::{DEFAULT_MOCK_MIN_PART_BYTES, MockS3Server, mock_s3, test_helpers};
#[cfg(unix)]
pub use lifecontext_blobs::{
    LOCAL_MARKER_FORMAT, LOCAL_MARKER_VERSION, LocalEncryptedAdminStore, LocalEncryptedBlobStore,
    LocalInspectResult, LocalKeyEnvelopeBackend, LocalQualifyCheck, LocalQualifyReport,
    LocalRecoverResult, LocalStoreMarker, TmpSweepStats, init_local_encrypted_store,
    inspect_local_encrypted_store, open_local_key_envelope_backend_for_maintenance,
    read_and_validate_marker, read_marker_from_dir, recover_existing_local_encrypted_store,
    run_local_filesystem_qualification,
};
pub use migrate::{
    DEFAULT_MIGRATE_CONCURRENCY, LocalPreflightConflict, MAX_MIGRATE_CONCURRENCY,
    MigrateBlobFailure, MigrateBlobsOptions, MigrateBlobsReport, MigrateCandidateRow,
    check_local_destination_preflight, copy_and_verify_single_blob,
    format_local_preflight_conflicts, open_registry_for_migrate_blobs, run_migrate_blobs,
};
pub use multipart::{
    BoxedPartStream, MultipartCaller, MultipartFraming, MultipartInitInput, MultipartInitResponse,
    MultipartPartResponse, MultipartStatusResponse, MultipartSweepStats, MultipartUploadService,
    compute_multipart_framing, hash_capability_token, multipart_error_response,
};
pub use routes::{FilesState, router};
pub use security::{
    INLINE_PREVIEW_MIMES, ParsedRange, SniffedMime, build_content_disposition,
    decode_header_filename, enforce_upload_mime_policy, escape_html, extract_and_validate_filename,
    extract_cookie, format_bytes, is_inline_preview_allowed, normalize_and_validate_mime_type,
    parse_byte_range, resolve_and_enforce_upload_policy, resolve_upload_mime, sanitize_filename,
    sniff_mime, verify_same_origin,
};
pub use upload::{
    CommitUploadParams, DirectUploadRequest, MAX_DESCRIPTION_BYTES, MAX_DESCRIPTION_CHARS,
    MAX_INLINE_BYTEA_BYTES, ReplaceMissingBehavior, StagedUpload, UploadedFileResult,
    commit_staged_upload, commit_staged_upload_with_file_id, map_multipart_error,
    map_multipart_rejection, read_bounded_multipart_text_field, read_multipart_file_prefix,
    resolve_file_size, stage_multipart_file_field, store_direct_upload,
    store_direct_upload_with_registry,
};
