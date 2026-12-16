use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result};
use axum::http::{StatusCode, header};
use lifecontext_blobs::s3::S3Error;
use lifecontext_core::config::{
    Config, DEFAULT_S3_CONNECT_TIMEOUT_SECS, DEFAULT_S3_PROVIDER_MAX_OBJECT_BYTES,
    DEFAULT_S3_PROVIDER_MAX_PART_BYTES, DEFAULT_S3_REQUEST_TIMEOUT_SECS, EncryptionMode,
    FilesConfig, GenerationConfig, RecipientPolicy, RuntimeSecrets, S3SseMode, S3StoreConfig,
    StoreEncryptionConfig,
};
use lifecontext_core::db::DbPools;
use lifecontext_core::error::{AppError, McpErrorCode};
use lifecontext_core::validated::{
    AgeRecipient, EffectiveScopes, S3Bucket, S3Prefix, S3Region, StoreId, UserId, Username,
};
use sqlx::postgres::PgPoolOptions;
use tokio::sync::Semaphore;
use uuid::Uuid;

use super::types::{is_definite_business_rejection, is_definite_complete_rejection};
use super::*;

fn test_s3_config(
    max_part: u64,
    max_obj: u64,
    chunks_override: Option<u32>,
) -> Result<S3StoreConfig> {
    let pq_id = age::pq::Identity::generate();
    let recipient = AgeRecipient::try_new(pq_id.to_public().to_string())?;
    let store_id = StoreId::now_v7();
    let (_, _, commitment) = lifecontext_blobs::crypto::GenKekEnvelope::generate(store_id, 1)?;
    Ok(S3StoreConfig {
        endpoint: "https://s3.example.test".to_string(),
        region: S3Region::try_new("auto")?,
        bucket: S3Bucket::try_new("test-bucket")?,
        prefix: S3Prefix::try_new("prod")?,
        path_style: true,
        allow_insecure_http: false,
        upload_cutoff_bytes: None,
        chunks_per_part: chunks_override,
        provider_max_part_bytes: max_part,
        provider_max_object_bytes: max_obj,
        sse: S3SseMode::None,
        request_timeout_secs: DEFAULT_S3_REQUEST_TIMEOUT_SECS,
        connect_timeout_secs: DEFAULT_S3_CONNECT_TIMEOUT_SECS,
        encryption: StoreEncryptionConfig {
            mode: EncryptionMode::Encrypted,
            store_id: Some(store_id),
            recipient_policy: RecipientPolicy::PqRequired,
            active_gen: Some(1),
            min_next_gen: Some(2),
            generations: vec![GenerationConfig { id: 1, commitment }],
            recipients: vec![recipient],
        },
    })
}

#[test]
fn framing_matches_rfc_0006_r2_table_and_enforces_ceilings() -> Result<()> {
    let files = FilesConfig {
        max_blob_bytes: 700 * 1024 * 1024 * 1024, // 700 GiB
        multipart_chunks_per_part: 16,
        max_proxied_chunks_per_part: 64,
        ..FilesConfig::default()
    };

    let s3_r2 = test_s3_config(
        DEFAULT_S3_PROVIDER_MAX_PART_BYTES,
        DEFAULT_S3_PROVIDER_MAX_OBJECT_BYTES,
        None,
    )?;
    assert_eq!(s3_r2.provider_max_chunks_per_part(), 5114);

    // 0-byte rejected with 400
    let err_empty = compute_multipart_framing(0, &files, &s3_r2)
        .err()
        .context("0-byte must fail")?;
    assert!(matches!(err_empty, AppError::BadRequest(_)));

    // Exact 16 MiB (single-part MPU M=1) -> 16_778_016 B ciphertext
    let f_16m = compute_multipart_framing(16 * 1_048_576, &files, &s3_r2)?;
    assert_eq!(f_16m.chunks_per_part, 16);
    assert_eq!(f_16m.part_size_bytes, 16_777_216);
    assert_eq!(f_16m.total_parts, 1);
    assert_eq!(f_16m.final_plaintext_bytes, 16_777_216);
    assert_eq!(f_16m.final_chunks, 16);
    assert_eq!(f_16m.expected_part_ciphertext_bytes(1), Some(16_778_016));
    assert_eq!(f_16m.total_ciphertext_bytes, 16_778_016);

    // 32 MiB + 1 byte (3 parts: P1=16 MiB, P2=16 MiB, P3=1 B)
    let size_32m1 = 32 * 1_048_576 + 1;
    let f_32m1 = compute_multipart_framing(size_32m1, &files, &s3_r2)?;
    assert_eq!(f_32m1.chunks_per_part, 16);
    assert_eq!(f_32m1.total_parts, 3);
    assert_eq!(f_32m1.expected_part_plaintext_bytes(1), Some(16_777_216));
    assert_eq!(f_32m1.expected_part_plaintext_bytes(2), Some(16_777_216));
    assert_eq!(f_32m1.expected_part_plaintext_bytes(3), Some(1));
    // Non-final parts MUST be 100% identical byte length (Cloudflare R2 invariant!)
    assert_eq!(f_32m1.expected_part_ciphertext_bytes(1), Some(16_777_856));
    assert_eq!(f_32m1.expected_part_ciphertext_bytes(2), Some(16_777_856));
    // Final 1-byte part: 1 + 40 + 160 = 201 B
    assert_eq!(f_32m1.expected_part_ciphertext_bytes(3), Some(201));
    assert_eq!(
        f_32m1.expected_part_ciphertext_bytes(1).unwrap_or(0)
            + f_32m1.expected_part_ciphertext_bytes(2).unwrap_or(0)
            + f_32m1.expected_part_ciphertext_bytes(3).unwrap_or(0),
        f_32m1.total_ciphertext_bytes
    );

    // Dynamic K scaling above 156.25 GiB (10_000 * 16 MiB): 200 GiB -> K = 21 (<= 64)
    let size_200g = 200 * 1024 * 1024 * 1024u64;
    let f_200g = compute_multipart_framing(size_200g, &files, &s3_r2)?;
    assert_eq!(f_200g.chunks_per_part, 21);
    assert!(f_200g.total_parts <= 10_000);

    // 625 GiB exact (10_000 * 64 MiB) -> K = 64 succeeds!
    let size_625g = 10_000u64 * 64 * 1_048_576;
    let f_625g = compute_multipart_framing(size_625g, &files, &s3_r2)?;
    assert_eq!(f_625g.chunks_per_part, 64);
    assert_eq!(f_625g.total_parts, 10_000);

    // 625 GiB + 1 B requires K = 65 > max_proxied_chunks_per_part (64) -> 413!
    let err_k = compute_multipart_framing(size_625g + 1, &files, &s3_r2)
        .err()
        .context("exceeding max_proxied_chunks_per_part must fail")?;
    assert!(matches!(err_k, AppError::PayloadTooLarge(_)));

    // Exceeding files.max_blob_bytes -> 413
    let err_max = compute_multipart_framing(files.max_blob_bytes + 1, &files, &s3_r2)
        .err()
        .context("exceeding max_blob_bytes must fail")?;
    assert!(matches!(err_max, AppError::PayloadTooLarge(_)));

    // Exceeding provider_max_object_bytes -> 413
    let small_obj_s3 = test_s3_config(DEFAULT_S3_PROVIDER_MAX_PART_BYTES, 1024 * 1024, None)?;
    let err_obj = compute_multipart_framing(1024 * 1024, &files, &small_obj_s3)
        .err()
        .context("ciphertext exceeding provider_max_object_bytes must fail")?;
    assert!(matches!(err_obj, AppError::PayloadTooLarge(_)));
    Ok(())
}

#[tokio::test]
async fn in_process_lock_prevents_concurrent_same_upload_and_releases_cleanly() -> Result<()> {
    let root = std::env::temp_dir().join(format!("lifecontext-mp-lock-{}", Uuid::now_v7()));
    let toml = format!(
        r#"
[server]
bind_addr = "127.0.0.1:8090"
public_base_url = "https://ctx.example.com"

[auth.provider]
id = "rauthy"
display_name = "Rauthy"
issuer = "https://id.ts.example.com/auth/v1"
client_id = "lifecontext-console"

[auth.external_as]
provider = "rauthy"
scopes_supported = ["context:read", "context:write", "vault:read", "vault:write"]
required_scopes = ["context:read"]

[files]
blob_dir = "{}"
"#,
        root.display()
    );
    let secrets =
        RuntimeSecrets::empty_for_db_url("postgres://lifecontext_mcp:pw@127.0.0.1:5432/context");
    let config = Arc::new(Config::from_toml_and_secrets(&toml, secrets)?);
    let main_pool = PgPoolOptions::new()
        .connect_lazy("postgres://lifecontext_mcp:pw@127.0.0.1:5432/context")?;
    let file_pool = PgPoolOptions::new()
        .connect_lazy("postgres://lifecontext_mcp:pw@127.0.0.1:5432/context")?;
    let pools = DbPools::from_pools(main_pool, file_pool, 10_000, 30_000);
    let svc = MultipartUploadService::new(config, pools, None, Arc::new(Semaphore::new(4)));

    let upload_a = Uuid::now_v7();
    let upload_b = Uuid::now_v7();
    let g1 = svc
        .try_acquire_in_process_lock(upload_a)
        .context("first lock must succeed")?;
    assert!(
        svc.try_acquire_in_process_lock(upload_a).is_none(),
        "second concurrent lock for same upload_id must fail"
    );
    let g_other = svc
        .try_acquire_in_process_lock(upload_b)
        .context("distinct upload_id must lock independently")?;
    drop(g1);
    assert!(
        svc.try_acquire_in_process_lock(upload_a).is_some(),
        "lock must be re-acquirable after drop"
    );
    drop(g_other);
    let _ = std::fs::remove_dir_all(&root);
    Ok(())
}

#[tokio::test]
async fn init_upload_rejects_local_default_store_with_400_coded_error() -> Result<()> {
    let root = std::env::temp_dir().join(format!("lifecontext-mp-local-{}", Uuid::now_v7()));
    let toml = format!(
        r#"
[server]
bind_addr = "127.0.0.1:8090"
public_base_url = "https://ctx.example.com"

[auth.provider]
id = "rauthy"
display_name = "Rauthy"
issuer = "https://id.ts.example.com/auth/v1"
client_id = "lifecontext-console"

[auth.external_as]
provider = "rauthy"
scopes_supported = ["context:read", "context:write", "vault:read", "vault:write"]
required_scopes = ["context:read"]

[files]
blob_dir = "{}"
"#,
        root.display()
    );
    let secrets =
        RuntimeSecrets::empty_for_db_url("postgres://lifecontext_mcp:pw@127.0.0.1:5432/context");
    let config = Arc::new(Config::from_toml_and_secrets(&toml, secrets)?);
    let main_pool = PgPoolOptions::new()
        .connect_lazy("postgres://lifecontext_mcp:pw@127.0.0.1:5432/context")?;
    let file_pool = PgPoolOptions::new()
        .connect_lazy("postgres://lifecontext_mcp:pw@127.0.0.1:5432/context")?;
    let pools = DbPools::from_pools(main_pool, file_pool, 10_000, 30_000);
    let svc = MultipartUploadService::new(config, pools, None, Arc::new(Semaphore::new(4)));
    assert!(!svc.is_s3_default_store());

    let caller = MultipartCaller {
        user_id: UserId::from_non_nil(Uuid::now_v7())?,
        username: Username::parse("alice")?,
        actor: "console-ui".to_string(),
        scopes: EffectiveScopes::console_full(),
        capability_token_hash: None,
    };
    let err = svc
        .init_upload(
            &caller,
            MultipartInitInput {
                item_id: Uuid::now_v7(),
                filename: "video.mp4".to_string(),
                description: String::new(),
                declared_mime_type: None,
                total_size_bytes: 20 * 1_048_576,
                expected_sha256: None,
                replace_file_id: None,
                reason: String::new(),
            },
        )
        .await
        .err()
        .context("local store must reject multipart init")?;
    assert!(matches!(
        err,
        AppError::Coded {
            status: StatusCode::BAD_REQUEST,
            code: "MULTIPART_UNSUPPORTED_STORE",
            ..
        }
    ));

    // Also check 503 response includes Retry-After header
    let resp = multipart_error_response(AppError::ServiceUnavailable("retry".to_string()));
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        resp.headers()
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok()),
        Some("5")
    );

    let _ = std::fs::remove_dir_all(&root);
    Ok(())
}

#[test]
fn definite_business_rejection_never_treats_transient_db_errors_as_abortable() {
    assert!(is_definite_business_rejection(&AppError::Forbidden(
        "no".to_string()
    )));
    assert!(is_definite_business_rejection(&AppError::Conflict(
        "archived".to_string()
    )));
    assert!(is_definite_business_rejection(&AppError::tool(
        McpErrorCode::ItemArchived,
        "archived"
    )));
    assert!(!is_definite_business_rejection(
        &AppError::ServiceUnavailable("busy".to_string())
    ));
    assert!(!is_definite_business_rejection(&AppError::tool(
        McpErrorCode::QueryTimeout,
        "timeout"
    )));
    assert!(!is_definite_business_rejection(&AppError::tool(
        McpErrorCode::LockTimeout,
        "lock"
    )));
    assert!(!is_definite_business_rejection(&AppError::Internal(
        anyhow::anyhow!("boom")
    )));
}

#[test]
fn definite_complete_rejection_classifies_only_non_404_429_4xx() {
    // Definite S3 4xx rejections (must transition completing -> abort_requested + 409 UPLOAD_CONFLICT).
    assert!(is_definite_complete_rejection(&S3Error::HttpStatus {
        status: 400,
        code: "InvalidPart".to_string(),
        message: "ETag mismatch".to_string(),
        retry_after: None,
    }));
    assert!(is_definite_complete_rejection(&S3Error::HttpStatus {
        status: 400,
        code: "EntityTooSmall".to_string(),
        message: "too small".to_string(),
        retry_after: None,
    }));
    assert!(is_definite_complete_rejection(&S3Error::HttpStatus {
        status: 403,
        code: "AccessDenied".to_string(),
        message: "denied".to_string(),
        retry_after: None,
    }));

    // Ambiguous or transient errors MUST preserve `completing` (return 503).
    assert!(!is_definite_complete_rejection(&S3Error::HttpStatus {
        status: 404,
        code: "NoSuchUpload".to_string(),
        message: "gone".to_string(),
        retry_after: None,
    }));
    assert!(!is_definite_complete_rejection(&S3Error::HttpStatus {
        status: 429,
        code: "SlowDown".to_string(),
        message: "rate limited".to_string(),
        retry_after: Some(Duration::from_secs(5)),
    }));
    assert!(!is_definite_complete_rejection(&S3Error::HttpStatus {
        status: 503,
        code: "ServiceUnavailable".to_string(),
        message: "busy".to_string(),
        retry_after: None,
    }));
    assert!(!is_definite_complete_rejection(&S3Error::HttpStatus {
        status: 200,
        code: "AmbiguousPost200Error".to_string(),
        message: "HTTP 200 error body".to_string(),
        retry_after: None,
    }));
    assert!(!is_definite_complete_rejection(&S3Error::Protocol(
        "malformed XML after HTTP 200".to_string()
    )));
    assert!(!is_definite_complete_rejection(&S3Error::Signing(
        "clock skew".to_string()
    )));
    assert!(!is_definite_complete_rejection(&S3Error::NotFound {
        key: "prod/blobs/aa/bb/id".to_string()
    }));
}
