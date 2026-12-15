pub mod blob_store;
pub mod capability;
pub mod crypto;
pub mod gc;
pub mod migrate;
#[cfg(any(test, feature = "test-util"))]
pub mod mock_s3;
pub mod multipart;
pub mod registry;
pub mod routes;
pub mod s3;
pub mod s3_store;
pub mod security;
pub mod upload;

pub use blob_store::LocalFsBlobStore;
pub use capability::{InMemoryCapabilityStore, generate_nonce_128, generate_token_256};
pub use crypto::{
    AuthenticatedLcb2Footer, GEN_KEK_COMMITMENT_DOMAIN, GEN_KEK_ENVELOPE_ALGORITHM,
    GEN_KEK_ENVELOPE_VERSION, GenKekEnvelope, LCB2_CHUNK_LOG2, LCB2_FLAGS, LCB2_FOOTER_AAD_BYTES,
    LCB2_FOOTER_MAGIC, LCB2_MAGIC, LCB2_NONCE_BYTES, LCB2_RECORD_AAD_BYTES,
    LCB2_SESSION_DEK_AAD_BYTES, LCB2_SESSION_DEK_AAD_PREFIX, LCB2_STREAM_KEY_INFO, LCB2_TAG_BYTES,
    LCB2_VERSION, LCB2_WRAPPED_DEK_AND_HASH_BYTES, LCB2_WRAPPED_SESSION_DEK_BYTES,
    Lcb2FooterHeader, Lcb2RangePlan, MAX_GEN_ENVELOPE_BYTES, ParsedIdentities, RecoveredBlobInfo,
    SHA256_CHECKPOINT_BYTES, SHA256_CHECKPOINT_VERSION, SHA256_SERIALIZED_STATE_BYTES,
    StoreKeyRuntime, build_record_aad, build_session_dek_aad, compute_gen_kek_commitment,
    decrypt_gen_kek_envelope, decrypt_gen_kek_envelope_unpinned, decrypt_lcb2_bytes,
    decrypt_lcb2_reader_to_writer, decrypt_lcb2_record, derive_lcb2_stream_key,
    deserialize_sha256_checkpoint, encrypt_gen_kek_envelope, encrypt_lcb2_bytes,
    encrypt_lcb2_record, encrypt_lcb2_record_with_nonce, lcb2_last_record_len, lcb2_num_chunks,
    open_lcb2_footer, open_lcb2_footer_with_lookup, parse_lcb2_footer_header, plan_lcb2_range,
    seal_lcb2_footer, seal_lcb2_footer_with_nonce, serialize_sha256_checkpoint, unwrap_session_dek,
    verify_gen_kek_commitment, wrap_session_dek, wrap_session_dek_with_nonce,
};
pub use gc::{
    GC_GRACE_PERIOD, GcBlobsOptions, GcBlobsReport, GcStats, StoreGcReport,
    min_safe_gc_grace_period, run_gc_blobs, run_gc_blobs_with_options, sweep_unreferenced_blobs,
    sweep_unreferenced_blobs_with_options,
};
pub use migrate::{
    DEFAULT_MIGRATE_CONCURRENCY, LocalPreflightConflict, MAX_MIGRATE_CONCURRENCY,
    MigrateBlobFailure, MigrateBlobsOptions, MigrateBlobsReport, MigrateCandidateRow,
    check_local_destination_preflight, copy_and_verify_single_blob,
    format_local_preflight_conflicts, run_migrate_blobs,
};
#[cfg(any(test, feature = "test-util"))]
pub use mock_s3::{DEFAULT_MOCK_MIN_PART_BYTES, MockS3Server};
pub use multipart::{
    BoxedPartStream, MultipartCaller, MultipartFraming, MultipartInitInput, MultipartInitResponse,
    MultipartPartResponse, MultipartStatusResponse, MultipartSweepStats, MultipartUploadService,
    compute_multipart_framing, hash_capability_token, multipart_error_response,
};
pub use registry::StoreRegistry;
pub use routes::{FilesState, router};
pub use s3::{
    CompleteMultipartOutput, CompletedPart, ContentRangeHeader, DeleteObjectError,
    DeleteObjectsOutput, GetObjectOutput, HeadObjectOutput, ListObjectsV2Output,
    MAX_DELETE_OBJECTS_BATCH, PutCondition, PutObjectOutput, S3Client, S3Error, S3ListedObject,
    S3QualificationReport, normalize_etag, run_s3_provider_qualification,
};
pub use s3_store::{S3AdminStore, S3BlobStore, VerifiedBlobReport};
pub use security::{
    INLINE_PREVIEW_MIMES, ParsedRange, SniffedMime, build_content_disposition,
    decode_header_filename, escape_html, extract_and_validate_filename, extract_cookie,
    format_bytes, is_inline_preview_allowed, normalize_and_validate_mime_type, parse_byte_range,
    resolve_upload_mime, sanitize_filename, sniff_mime, verify_same_origin,
};
pub use upload::{
    CommitUploadParams, DirectUploadRequest, MAX_DESCRIPTION_BYTES, MAX_DESCRIPTION_CHARS,
    MAX_INLINE_BYTEA_BYTES, ReplaceMissingBehavior, StagedUpload, UploadedFileResult,
    commit_staged_upload, commit_staged_upload_with_file_id, store_direct_upload,
};
