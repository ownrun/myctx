#![expect(clippy::disallowed_methods, reason = "upload sessions live in mcp.*")]

use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use myctx_blobs::crypto::{compute_gen_kek_commitment, open_lcb2_footer, wrap_session_dek};
use myctx_blobs::s3::{CompletedPart, S3Error};
use myctx_blobs::s3_store::S3EncryptedBlobStore;
use myctx_core::db::TxContext;
use myctx_core::error::{AppError, UploadErrorCode};
use myctx_core::types::{
    BlobRef, FileStorageKind, LCB2_CHUNK_BYTES, LCB2_FOOTER_BYTES, MultipartUploadStatus,
    lcb2_ciphertext_len,
};
use myctx_core::validated::{
    AgentId, AuditReason, AuthScope, BlobId, DocumentUuid, EffectiveScopes, FileUuid,
    ShortDescription, StoreId, StoreName, UploadUuid, UserId,
};
use myctx_core::{RowEntityUuid, RowTimestamp, RowValidated};
use rand::Rng as _;
use sqlx::Row as _;
use subtle::ConstantTimeEq as _;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::FileTransfers;
use super::UploadCompletion;
use super::types::{
    CompletePhaseAction, FooterReconcileOutcome, MultipartCaller, MultipartInitInput,
    MultipartInitResponse, MultipartStatusResponse, SessionAccessRow, UploadSessionRow,
    VerifiedSessionStore, acquire_upload_advisory_lock, compute_multipart_framing,
    hash_capability_token, is_definite_business_rejection, is_definite_complete_rejection,
    load_completed_parts, parse_session_row, parse_upload_status,
};
use crate::security::{extract_and_validate_filename, normalize_and_validate_mime_type};
use crate::upload::{
    CommitUploadParams, ReplaceMissingBehavior, StagedUpload, UploadDestination,
    UploadedFileResult, commit_staged_upload_with_file_id,
};

impl FileTransfers {
    /// Authenticate a `/u/{tok}/multipart/{upload_id}/*` request after `init`:
    /// hashes `tok` with SHA-256, compares constant-time against `capability_token_hash`,
    /// enforces `expires_at > now()`, and verifies the user is still enabled in `mcp.users_ro`.
    pub async fn authenticate_capability_session(
        &self,
        tok: &str,
        upload_id: UploadUuid,
    ) -> Result<MultipartCaller, AppError> {
        let provided_hash = hash_capability_token(tok);
        let row = sqlx::query(
            "SELECT
               user_id,
               actor, agent_id,
               capability_token_hash,
               created_at,
               (expires_at <= now()) AS is_expired
             FROM mcp.blob_uploads
             WHERE id = $1",
        )
        .bind(upload_id.as_uuid())
        .fetch_optional(self.pools.main_pool())
        .await
        .map_err(AppError::from_sqlx)?;

        let Some(row) = row else {
            return Err(AppError::NotFound("Upload session not found.".to_string()));
        };
        let stored_hash: Option<Vec<u8>> = row.get("capability_token_hash");
        let Some(stored_hash) = stored_hash else {
            return Err(AppError::NotFound("Upload session not found.".to_string()));
        };
        if stored_hash.len() != 32 || !bool::from(stored_hash.as_slice().ct_eq(&provided_hash)) {
            return Err(AppError::NotFound("Upload session not found.".to_string()));
        }
        let is_expired: bool = row.get("is_expired");
        if is_expired {
            return Err(AppError::Gone("Upload session has expired.".to_string()));
        }

        let created_at: Timestamp = row.timestamp("created_at");
        let raw_user_id: Uuid = row.get("user_id");
        let user_id = UserId::from_non_nil(raw_user_id).map_err(|e| {
            AppError::Internal(anyhow::anyhow!("invalid user_id in mcp.blob_uploads: {e}"))
        })?;
        let Some(db_user) = self.pools.lookup_user_by_id(user_id).await? else {
            return Err(AppError::Forbidden("User account is disabled.".to_string()));
        };
        if !db_user.enabled {
            return Err(AppError::Forbidden("User account is disabled.".to_string()));
        }
        if let Some(cutoff) = db_user.tokens_valid_after
            && created_at < cutoff
        {
            return Err(AppError::Gone(
                "Upload session has been revoked.".to_string(),
            ));
        }

        let cap_scopes =
            EffectiveScopes::from_scopes([AuthScope::VaultRead, AuthScope::VaultWrite]).map_err(
                |e| {
                    AppError::Internal(anyhow::anyhow!(
                        "failed constructing capability vault scopes: {e}"
                    ))
                },
            )?;

        let agent_id = row
            .get::<Option<String>, _>("agent_id")
            .map(AgentId::try_new)
            .transpose()
            .map_err(|err| {
                AppError::Internal(anyhow::anyhow!(
                    "invalid agent_id in mcp.blob_uploads: {err}"
                ))
            })?;
        Ok(MultipartCaller {
            user_id: db_user.user_id,
            username: db_user.username,
            actor: row.get("actor"),
            scopes: cap_scopes.with_agent(agent_id),
            capability_token_hash: Some(provided_hash),
        })
    }

    /// Verify that `upload_id` exists, belongs to `caller`, and targets `expected_document_id`
    /// (for Console `/api/content/documents/{id}/files/multipart/{upload_id}/*` route scoping).
    pub async fn assert_upload_belongs_to_document(
        &self,
        caller: &MultipartCaller,
        upload_id: UploadUuid,
        expected_document_id: DocumentUuid,
    ) -> Result<(), AppError> {
        let access = self.load_session_access(caller, upload_id).await?;
        if access.document_id != expected_document_id {
            return Err(AppError::NotFound("Upload session not found.".to_string()));
        }
        Ok(())
    }

    async fn load_session_access(
        &self,
        caller: &MultipartCaller,
        upload_id: UploadUuid,
    ) -> Result<SessionAccessRow, AppError> {
        let row = sqlx::query(
            "SELECT
               user_id,
               document_id,
               capability_token_hash,
               status,
               (expires_at <= now()) AS is_expired
             FROM mcp.blob_uploads
             WHERE id = $1",
        )
        .bind(upload_id.as_uuid())
        .fetch_optional(self.pools.main_pool())
        .await
        .map_err(AppError::from_sqlx)?;

        let Some(row) = row else {
            return Err(AppError::NotFound("Upload session not found.".to_string()));
        };
        let raw_status: String = row.get("status");
        let access = SessionAccessRow {
            user_id: row.get("user_id"),
            document_id: row.entity_uuid("document_id")?,
            capability_token_hash: row.get("capability_token_hash"),
            status: parse_upload_status(&raw_status)?,
            is_expired: row.get("is_expired"),
        };

        if access.user_id != caller.user_id.as_uuid() {
            return Err(AppError::NotFound("Upload session not found.".to_string()));
        }
        if let Some(ref caller_hash) = caller.capability_token_hash {
            let matches_cap = access
                .capability_token_hash
                .as_deref()
                .is_some_and(|h| h.len() == 32 && bool::from(h.ct_eq(caller_hash)));
            if !matches_cap {
                return Err(AppError::NotFound("Upload session not found.".to_string()));
            }
            if access.is_expired {
                return Err(AppError::Gone("Upload session has expired.".to_string()));
            }
        }
        Ok(access)
    }

    fn upload_context(&self, caller: &MultipartCaller) -> TxContext {
        TxContext::read_only(
            caller.user_id,
            caller.scopes.clone(),
            caller.actor.clone(),
            self.pools.default_statement_timeout(),
        )
    }

    async fn verify_live_write_authz(
        &self,
        caller: &MultipartCaller,
        document_id: DocumentUuid,
        replace_file_id: Option<FileUuid>,
    ) -> Result<(), AppError> {
        UploadDestination::Existing(document_id)
            .preflight(
                &self.pools,
                &self.upload_context(caller),
                replace_file_id,
                ReplaceMissingBehavior::Conflict,
            )
            .await
    }

    async fn verify_live_read_authz(
        &self,
        caller: &MultipartCaller,
        document_id: DocumentUuid,
    ) -> Result<(), AppError> {
        let tx_ctx = self.upload_context(caller);
        self.pools
            .with_user_tx(&tx_ctx, move |tx| {
                Box::pin(async move {
                    let row =
                        sqlx::query("SELECT 1 FROM context.vault_parent_document_meta($1, false)")
                            .bind(document_id.as_uuid())
                            .fetch_optional(&mut **tx)
                            .await
                            .map_err(AppError::from_sqlx)?;
                    if row.is_none() {
                        return Err(AppError::NotFound(
                            "Target document not accessible.".to_string(),
                        ));
                    }
                    Ok(())
                })
            })
            .await
    }

    /// A lost init response leaves the holder with only their original link.
    /// Recover the open session by digest, then repeat normal session authorization.
    pub(crate) async fn resume_link_init(
        &self,
        token: &str,
        declaration: [u8; 32],
    ) -> Result<MultipartInitResponse, AppError> {
        let row: Option<(Uuid, Option<Vec<u8>>, i32)> = sqlx::query_as(
            "SELECT id,declaration_digest,chunks_per_part FROM mcp.blob_uploads
           WHERE capability_token_hash=$1 AND status<>'aborted'
             ORDER BY created_at DESC LIMIT 1",
        )
        .bind(hash_capability_token(token).as_slice())
        .fetch_optional(self.pools.main_pool())
        .await?;
        let (raw_id, digest, chunks) =
            row.ok_or_else(|| AppError::NotFound("Upload link is invalid or expired.".into()))?;
        let id = UploadUuid::from_non_nil(raw_id).map_err(|err| AppError::Internal(err.into()))?;
        let caller = self.authenticate_capability_session(token, id).await?;
        let status = self.get_status(&caller, id).await?;
        if digest.as_deref() != Some(declaration.as_slice())
            || status.status != MultipartUploadStatus::Open
        {
            return Err(AppError::Conflict(
                "The link already opened a different upload.".into(),
            ));
        }
        Ok(MultipartInitResponse {
            upload_id: id,
            file_id: status.file_id,
            document_id: status.document_id,
            store_name: status.store_name,
            filename: status.filename,
            total_size_bytes: status.total_size_bytes,
            part_size_bytes: status.part_size_bytes,
            total_parts: status.total_parts,
            chunks_per_part: chunks as u32,
            next_part_number: status.next_part_number,
            expires_at: status.expires_at,
        })
    }

    /// 1. `POST .../multipart/init`: validate framing, preflight RLS, enforce open-upload quota,
    ///    persist `initializing` row with 72B wrapped DEK, initiate S3 MPU, and open the session.
    pub async fn init_upload(
        &self,
        caller: &MultipartCaller,
        input: MultipartInitInput,
    ) -> Result<MultipartInitResponse, AppError> {
        self.init_claimed_upload(caller, input, None).await
    }

    pub(crate) async fn init_claimed_upload(
        &self,
        caller: &MultipartCaller,
        input: MultipartInitInput,
        claim: Option<(Uuid, [u8; 32])>,
    ) -> Result<MultipartInitResponse, AppError> {
        if caller.is_capability_link() != claim.is_some() {
            return Err(AppError::Conflict(
                "Multipart link requires a current claim.".into(),
            ));
        }
        let Some(s3_store) = self.default_s3_store() else {
            return Err(AppError::upload(
                UploadErrorCode::MultipartUnsupportedStore,
                "Resumable multipart upload requires an encrypted S3 default_store.",
            ));
        };

        let filename = extract_and_validate_filename(&input.filename)?;
        let description = ShortDescription::try_truncated(&input.description)?;
        let declared_mime_type = match input.declared_mime_type.as_deref() {
            Some(raw) if !raw.trim().is_empty() => {
                let norm = normalize_and_validate_mime_type(raw).ok_or_else(|| {
                    AppError::BadRequest(
                        "Invalid mime_type format (expected lowercase type/subtype such as application/pdf)."
                            .to_string(),
                    )
                })?;
                Some(norm)
            }
            _ => None,
        };
        let expected_sha256 = input.expected_sha256;
        let actor = if caller.actor.trim().is_empty() {
            "myctx-upload".to_string()
        } else {
            caller.actor.trim().to_string()
        };
        let reason = AuditReason::parse_or_default(Some(&input.reason), "Multipart file upload")?;

        let framing = compute_multipart_framing(
            input.total_size_bytes,
            &self.config.files,
            s3_store.store_config(),
        )?;

        // Live preflight RLS, write permission, vault USAGE, and optional replace_file_id check.
        self.verify_live_write_authz(caller, input.document_id, input.replace_file_id)
            .await?;
        self.pools
            .check_file_size(&self.upload_context(caller), input.total_size_bytes)
            .await?;

        let runtime = s3_store.key_runtime();
        let store_id = runtime.store_id();
        let (gen_id, gen_kek) = runtime.active_gen_kek().map_err(AppError::Internal)?;
        let gen_commitment =
            compute_gen_kek_commitment(store_id, gen_id, gen_kek).map_err(anyhow::Error::from)?;

        let upload_id = UploadUuid::now_v7();
        let file_id = FileUuid::now_v7();
        let blob_id = BlobId::now_v7();
        let s3_key = s3_store.store_config().blob_object_key(blob_id);

        let mut per_blob_dek = Zeroizing::new([0u8; 32]);
        rand::rng().fill_bytes(&mut *per_blob_dek);
        let wrapped_dek = wrap_session_dek(
            gen_kek,
            store_id,
            gen_id,
            blob_id,
            input.total_size_bytes,
            &per_blob_dek,
        )
        .map_err(AppError::Internal)?;
        drop(per_blob_dek);

        let ttl = jiff::SignedDuration::try_from(self.config.files.multipart_session_ttl)
            .unwrap_or(jiff::SignedDuration::from_hours(24));
        let expires_at = Timestamp::now() + ttl;
        let total_size_i64 = i64::try_from(input.total_size_bytes).map_err(|_out_of_range| {
            AppError::PayloadTooLarge("File size exceeds BIGINT maximum.".to_string())
        })?;
        let part_size_i64 = i64::try_from(framing.part_size_bytes).map_err(|_out_of_range| {
            AppError::PayloadTooLarge("Part size exceeds BIGINT maximum.".to_string())
        })?;
        let chunks_per_part_i32 =
            i32::try_from(framing.chunks_per_part).map_err(|_out_of_range| {
                AppError::PayloadTooLarge("chunks_per_part exceeds INTEGER maximum.".to_string())
            })?;
        let total_parts_i32 = i32::try_from(framing.total_parts).map_err(|_out_of_range| {
            AppError::PayloadTooLarge("total_parts exceeds INTEGER maximum.".to_string())
        })?;
        let max_open = self.config.files.max_open_uploads_per_user as i64;

        // Serialize per-user quota check + `initializing` row insert BEFORE calling S3.
        let mut init_tx = self
            .pools
            .main_pool()
            .begin()
            .await
            .map_err(AppError::from_sqlx)?;
        sqlx::query(
            "SELECT pg_advisory_xact_lock(
               hashtextextended('myctx:blob_uploads_quota:' || $1::text, 0)
             )",
        )
        .bind(caller.user_id.as_uuid().to_string())
        .execute(&mut *init_tx)
        .await
        .map_err(AppError::from_sqlx)?;

        // Reclaim any stale `initializing` row (> 60s) holding this capability token hash so a
        // dropped/crashed `init` never deadlocks `/u/{tok}` with 23505 until the hourly sweeper.
        let cap_hash_slice = caller.capability_token_hash.as_ref().map(|h| h.as_slice());
        if let Some(cap_hash) = cap_hash_slice {
            sqlx::query(
                "UPDATE mcp.blob_uploads
                 SET status = 'aborted',
                     encrypted_dek = NULL,
                     updated_at = now()
                 WHERE capability_token_hash = $1
                   AND status = 'initializing'
                   AND updated_at < now() - interval '60 seconds'",
            )
            .bind(cap_hash)
            .execute(&mut *init_tx)
            .await
            .map_err(AppError::from_sqlx)?;
        }

        let active_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*)
             FROM mcp.blob_uploads
             WHERE user_id = $1
               AND status IN ('initializing', 'open', 'completing', 'object_committed')
               AND (status <> 'open' OR expires_at > now())",
        )
        .bind(caller.user_id.as_uuid())
        .fetch_one(&mut *init_tx)
        .await
        .map_err(AppError::from_sqlx)?;

        if active_count >= max_open {
            return Err(AppError::upload(
                UploadErrorCode::TooManyOpenUploads,
                format!(
                    "Maximum open multipart uploads ({max_open}) reached; complete or cancel an existing upload first."
                ),
            ));
        }

        sqlx::query(
            "INSERT INTO mcp.blob_uploads (
               id, file_id, user_id, actor, document_id, replace_file_id, capability_token_hash,
               store_name, store_id, blob_id, s3_key, s3_upload_id,
               upload_mode, encryption_mode, format_version, chunk_size_bytes, chunks_per_part,
               gen_id, gen_commitment, encrypted_dek,
               filename, description, declared_mime_type, reason,
               total_size_bytes, part_size_bytes, total_parts,
               next_part_number, expected_sha256, status, expires_at, agent_id, is_secret
             ) VALUES (
               $1, $2, $3, $4, $5, $6, $7,
               $8, $9, $10, $11, NULL,
               'proxied', 'encrypted', 2, $12, $13,
               $14, $15, $16,
               $17, $18, $19, $20,
               $21, $22, $23,
               1, $24, 'initializing', $25, $26, $27
             )",
        )
        .bind(upload_id.as_uuid())
        .bind(file_id.as_uuid())
        .bind(caller.user_id.as_uuid())
        .bind(&actor)
        .bind(input.document_id.as_uuid())
        .bind(input.replace_file_id.map(FileUuid::into_uuid))
        .bind(cap_hash_slice)
        .bind(s3_store.store_name().as_str())
        .bind(store_id.as_uuid())
        .bind(blob_id.as_uuid())
        .bind(&s3_key)
        .bind(LCB2_CHUNK_BYTES as i32)
        .bind(chunks_per_part_i32)
        .bind(i64::from(gen_id))
        .bind(gen_commitment.as_hex())
        .bind(&wrapped_dek[..])
        .bind(&filename)
        .bind(description.as_str())
        .bind(declared_mime_type.as_deref())
        .bind(reason.as_str())
        .bind(total_size_i64)
        .bind(part_size_i64)
        .bind(total_parts_i32)
        .bind(
            expected_sha256
                .as_ref()
                .map(myctx_core::validated::Sha256Hex::as_str),
        )
        .bind(expires_at.to_sqlx())
        .bind(caller.scopes.agent_id().map(AgentId::as_str))
        .bind(input.is_secret)
        .execute(&mut *init_tx)
        .await
        .map_err(AppError::from_sqlx)?;

        init_tx.commit().await.map_err(AppError::from_sqlx)?;

        // Call S3 CreateMultipartUpload outside any DB transaction.
        let s3_upload_id = match s3_store
            .s3_client()
            .create_multipart_upload(&s3_key, Some("application/octet-stream"))
            .await
        {
            Ok(uid) => uid,
            Err(s3_err) => {
                tracing::error!(
                    upload_id = %upload_id,
                    store = %s3_store.store_name(),
                    error = %s3_err,
                    "S3 CreateMultipartUpload failed during multipart init"
                );
                if let Err(db_err) = sqlx::query(
                    "UPDATE mcp.blob_uploads
                     SET status = 'aborted',
                         encrypted_dek = NULL,
                         updated_at = now()
                     WHERE id = $1 AND status = 'initializing'",
                )
                .bind(upload_id.as_uuid())
                .execute(self.pools.main_pool())
                .await
                {
                    tracing::warn!(
                        upload_id = %upload_id,
                        error = %db_err,
                        "failed marking initializing upload aborted after S3 CreateMultipartUpload failure"
                    );
                }
                return Err(AppError::ServiceUnavailable(
                    "Object storage failed to initiate multipart upload; please retry.".to_string(),
                ));
            }
        };

        // Stage outside SQL, then spend the claim and open the session atomically.
        // A lost COMMIT response must not abort an upload that actually opened.
        let opening = async {
            let mut tx = self.pools.main_pool().begin().await?;
            let owned = if let Some((ticket, _)) = claim {
                sqlx::query_scalar::<_, Option<bool>>("SELECT mcp.spend_multipart_link($1,$2,$3)")
                    .bind(cap_hash_slice)
                    .bind(ticket)
                    .bind(upload_id.as_uuid())
                    .fetch_one(&mut *tx)
                    .await?
                    == Some(true)
            } else {
                true
            };
            let opened = owned
                && sqlx::query(
                    "UPDATE mcp.blob_uploads SET s3_upload_id=$2, status='open',
                declaration_digest=$3,updated_at=now() WHERE id=$1 AND status='initializing'",
                )
                .bind(upload_id.as_uuid())
                .bind(&s3_upload_id)
                .bind(claim.as_ref().map(|(_, digest)| digest.as_slice()))
                .execute(&mut *tx)
                .await?
                .rows_affected()
                    == 1;
            if !opened {
                return Err(AppError::upload(
                    UploadErrorCode::UploadAborted,
                    "Upload session was aborted during initialization.",
                ));
            }
            Ok(tx)
        }
        .await;
        let (result, commit_sent) = match opening {
            Ok(tx) => (tx.commit().await.map_err(AppError::from_sqlx), true),
            Err(err) => (Err(err), false),
        };
        if let Err(error) = result {
            // COMMIT can fail on the wire after PostgreSQL has opened the
            // session. Never abort S3 on an unknown commit outcome.
            match self
                .reconcile_open(upload_id, &s3_store, &s3_key, &s3_upload_id)
                .await
            {
                Ok(true) => {}
                Ok(false) => return Err(error),
                Err(db_err) => {
                    // Before COMMIT we know this attempt cannot publish, even
                    // if the database is still unreachable during cleanup.
                    if !commit_sent
                        && let Err(err) = s3_store
                            .s3_client()
                            .abort_multipart_upload(&s3_key, &s3_upload_id)
                            .await
                    {
                        tracing::warn!(%upload_id,error=%err,"failed aborting unopened multipart upload");
                    }
                    return Err(db_err);
                }
            }
        }

        tracing::info!(
            upload_id = %upload_id,
            file_id = %file_id,
            document_id = %input.document_id,
            store = %s3_store.store_name(),
            total_size_bytes = input.total_size_bytes,
            part_size_bytes = framing.part_size_bytes,
            total_parts = framing.total_parts,
            "initialized durable S3 multipart upload"
        );

        Ok(MultipartInitResponse {
            upload_id,
            file_id,
            document_id: input.document_id,
            store_name: s3_store.store_name().clone(),
            filename,
            total_size_bytes: input.total_size_bytes,
            part_size_bytes: framing.part_size_bytes,
            total_parts: framing.total_parts,
            chunks_per_part: framing.chunks_per_part,
            next_part_number: 1,
            expires_at,
        })
    }

    /// The conditional update waits for any in-doubt transaction on this
    /// row. A rollback leaves the link reusable immediately. Persist the S3
    /// handle for the sweeper before attempting cleanup outside PostgreSQL.
    async fn reconcile_open(
        &self,
        upload_id: UploadUuid,
        store: &S3EncryptedBlobStore,
        key: &str,
        s3_id: &str,
    ) -> Result<bool, AppError> {
        let pool = self.pools.main_pool();
        let pending = sqlx::query(
            "UPDATE mcp.blob_uploads
             SET status='abort_requested',s3_upload_id=$2,capability_token_hash=NULL,updated_at=now()
             WHERE id=$1 AND status='initializing'",
        )
        .bind(upload_id.as_uuid())
        .bind(s3_id)
        .execute(pool)
        .await?
        .rows_affected()
            == 1;
        if !pending {
            let observed: Option<(String, Option<String>)> =
                sqlx::query_as("SELECT status,s3_upload_id FROM mcp.blob_uploads WHERE id=$1")
                    .bind(upload_id.as_uuid())
                    .fetch_optional(pool)
                    .await?;
            if let Some((status, Some(saved))) = observed {
                // A committed session (or its own cleanup) owns the object.
                return Ok(status == "open" && saved == s3_id);
            }
            // A cancellation or stale initialization cleanup may have already
            // closed this row before S3 returned its ID.
        }
        if let Err(err) = store.s3_client().abort_multipart_upload(key, s3_id).await {
            tracing::warn!(%upload_id,error=%err,"failed aborting unopened multipart upload");
        } else if pending {
            sqlx::query(
                "UPDATE mcp.blob_uploads SET status='aborted',encrypted_dek=NULL,updated_at=now()
                 WHERE id=$1 AND status='abort_requested'",
            )
            .bind(upload_id.as_uuid())
            .execute(pool)
            .await?;
        }
        Ok(false)
    }

    /// 3. `GET .../multipart/{upload_id}/status`: live authz + current session state and cursor.
    pub async fn get_status(
        &self,
        caller: &MultipartCaller,
        upload_id: UploadUuid,
    ) -> Result<MultipartStatusResponse, AppError> {
        let access = self.load_session_access(caller, upload_id).await?;
        if access.status.is_terminal() {
            self.verify_live_read_authz(caller, access.document_id)
                .await?;
        } else {
            self.verify_live_write_authz(caller, access.document_id, None)
                .await?;
        }

        let row = sqlx::query(session_select_sql!("WHERE id = $1"))
            .bind(upload_id.as_uuid())
            .fetch_optional(self.pools.main_pool())
            .await
            .map_err(AppError::from_sqlx)?;
        let Some(row) = row else {
            return Err(AppError::NotFound("Upload session not found.".to_string()));
        };
        let session = parse_session_row(&row)?;
        if session.user_id != caller.user_id.as_uuid() {
            return Err(AppError::NotFound("Upload session not found.".to_string()));
        }
        if caller.is_capability_link() && session.is_expired {
            return Err(AppError::Gone("Upload session has expired.".to_string()));
        }

        let total_size_bytes = session.total_size_u64()?;
        let part_size_bytes = session.part_size_u64()?;
        let total_parts = session.total_parts_u32()?;
        let next_part_number = session.next_part_u32()?;
        let uploaded_bytes = session.uploaded_bytes();
        let active_in_flight = if session.lease_active {
            session.in_flight_part.and_then(|p| u32::try_from(p).ok())
        } else {
            None
        };

        Ok(MultipartStatusResponse {
            upload_id: session.id,
            file_id: session.file_id,
            document_id: session.document_id,
            store_name: session.store_name,
            filename: session.filename,
            status: session.status,
            total_size_bytes,
            part_size_bytes,
            total_parts,
            next_part_number,
            uploaded_bytes,
            in_flight_part: active_in_flight,
            complete_ready: session.status == MultipartUploadStatus::Open
                && next_part_number > total_parts
                && active_in_flight.is_none(),
            resolved_mime_type: session.resolved_mime_type,
            computed_sha256: session.computed_sha256,
            created_at: session.created_at,
            updated_at: session.updated_at,
            expires_at: session.expires_at,
        })
    }

    /// 4. `POST .../multipart/{upload_id}/complete`: durable completion state machine
    ///    (`open -> completing -> object_committed -> published`), returning `201 Created` on
    ///    publication or idempotent `200 OK` if already `published`.
    pub async fn complete_upload(
        &self,
        caller: &MultipartCaller,
        upload_id: UploadUuid,
    ) -> Result<(UploadCompletion, UploadedFileResult), AppError> {
        let access = self.load_session_access(caller, upload_id).await?;
        if access.status == MultipartUploadStatus::Published {
            self.verify_live_read_authz(caller, access.document_id)
                .await?;
        } else {
            self.verify_live_write_authz(caller, access.document_id, None)
                .await?;
        }

        // Brief FOR UPDATE transition step.
        let action = {
            let mut tx = self
                .pools
                .main_pool()
                .begin()
                .await
                .map_err(AppError::from_sqlx)?;
            let row = sqlx::query(session_select_sql!("WHERE id = $1 FOR UPDATE"))
                .bind(upload_id.as_uuid())
                .fetch_optional(&mut *tx)
                .await
                .map_err(AppError::from_sqlx)?;
            let Some(row) = row else {
                return Err(AppError::NotFound("Upload session not found.".to_string()));
            };
            let session = parse_session_row(&row)?;
            if session.user_id != caller.user_id.as_uuid() {
                return Err(AppError::NotFound("Upload session not found.".to_string()));
            }
            if let Some(ref caller_hash) = caller.capability_token_hash {
                let ok = session
                    .capability_token_hash
                    .as_deref()
                    .is_some_and(|h| h.len() == 32 && bool::from(h.ct_eq(caller_hash)));
                if !ok {
                    return Err(AppError::NotFound("Upload session not found.".to_string()));
                }
                if session.is_expired {
                    return Err(AppError::Gone("Upload session has expired.".to_string()));
                }
            }

            match session.status {
                MultipartUploadStatus::Published => CompletePhaseAction::AlreadyPublished {
                    file_id: session.file_id,
                    replace_file_id: session.replace_file_id,
                },
                MultipartUploadStatus::Initializing => {
                    return Err(AppError::upload(
                        UploadErrorCode::UploadInitializing,
                        "Upload session is still initializing.",
                    ));
                }
                MultipartUploadStatus::AbortRequested | MultipartUploadStatus::Aborted => {
                    return Err(AppError::upload(
                        UploadErrorCode::UploadAborted,
                        "Upload session has been aborted.",
                    ));
                }
                MultipartUploadStatus::ObjectCommitted => CompletePhaseAction::RunPublish {
                    session: Box::new(session),
                },
                MultipartUploadStatus::Completing => {
                    if !session.is_stale_15m {
                        return Err(AppError::upload(
                            UploadErrorCode::CompletionInProgress,
                            "Upload completion is already in progress.",
                        ));
                    }
                    let VerifiedSessionStore {
                        s3_store,
                        store_id,
                        gen_id,
                        ..
                    } = self.resolve_verified_session_store(&session, false)?;
                    sqlx::query("UPDATE mcp.blob_uploads SET updated_at = now() WHERE id = $1")
                        .bind(upload_id.as_uuid())
                        .execute(&mut *tx)
                        .await
                        .map_err(AppError::from_sqlx)?;
                    let parts = load_completed_parts(&mut *tx, upload_id).await?;
                    tx.commit().await.map_err(AppError::from_sqlx)?;
                    CompletePhaseAction::RunS3Complete {
                        session: Box::new(session),
                        s3_store,
                        store_id,
                        gen_id,
                        parts,
                    }
                }
                MultipartUploadStatus::Open => {
                    if session.is_expired {
                        return Err(AppError::Gone("Upload session has expired.".to_string()));
                    }
                    if session.in_flight_part.is_some() && session.lease_active {
                        return Err(AppError::upload(
                            UploadErrorCode::PartInFlight,
                            "A part upload is currently in flight; wait for it to finish before completing.",
                        ));
                    }
                    let total_parts = session.total_parts_u32()?;
                    let next_part = session.next_part_u32()?;
                    if next_part != total_parts + 1 {
                        return Err(AppError::upload_with_details(
                            UploadErrorCode::IncompleteUpload,
                            format!(
                                "Upload is incomplete: expected part {next_part} of {total_parts}."
                            ),
                            serde_json::json!({
                                "next_part_number": next_part,
                                "total_parts": total_parts,
                            }),
                        ));
                    }

                    let VerifiedSessionStore {
                        s3_store,
                        store_id,
                        gen_id,
                        ..
                    } = self.resolve_verified_session_store(&session, true)?;

                    let Some(ref computed_sha) = session.computed_sha256 else {
                        return Err(AppError::Internal(anyhow::anyhow!(
                            "complete upload missing computed_sha256"
                        )));
                    };
                    if let Some(ref expected_sha) = session.expected_sha256
                        && !bool::from(computed_sha.as_bytes().ct_eq(expected_sha.as_bytes()))
                    {
                        sqlx::query(
                            "UPDATE mcp.blob_uploads
                             SET status = 'abort_requested',
                                 in_flight_part = NULL,
                                 in_flight_attempt_id = NULL,
                                 in_flight_until = NULL,
                                 updated_at = now()
                             WHERE id = $1 AND status = 'open'",
                        )
                        .bind(upload_id.as_uuid())
                        .execute(&mut *tx)
                        .await
                        .map_err(AppError::from_sqlx)?;
                        tx.commit().await.map_err(AppError::from_sqlx)?;
                        return Err(AppError::upload(
                            UploadErrorCode::ChecksumMismatch,
                            "Uploaded content SHA-256 does not match expected_sha256.",
                        ));
                    }

                    let parts = load_completed_parts(&mut *tx, upload_id).await?;
                    if parts.len() != total_parts as usize {
                        return Err(AppError::Internal(anyhow::anyhow!(
                            "part table count {} does not match total_parts {total_parts}",
                            parts.len()
                        )));
                    }

                    sqlx::query(
                        "UPDATE mcp.blob_uploads
                         SET status = 'completing',
                             in_flight_part = NULL,
                             in_flight_attempt_id = NULL,
                             in_flight_until = NULL,
                             updated_at = now()
                         WHERE id = $1 AND status = 'open'",
                    )
                    .bind(upload_id.as_uuid())
                    .execute(&mut *tx)
                    .await
                    .map_err(AppError::from_sqlx)?;
                    tx.commit().await.map_err(AppError::from_sqlx)?;

                    CompletePhaseAction::RunS3Complete {
                        session: Box::new(session),
                        s3_store,
                        store_id,
                        gen_id,
                        parts,
                    }
                }
            }
        };

        let session = match action {
            CompletePhaseAction::AlreadyPublished {
                file_id,
                replace_file_id,
            } => {
                let res = self
                    .fetch_published_file_result(caller, file_id, replace_file_id)
                    .await?;
                return Ok((UploadCompletion::AlreadyPublished, res));
            }
            CompletePhaseAction::RunPublish { session } => session,
            CompletePhaseAction::RunS3Complete {
                session,
                s3_store,
                store_id,
                gen_id,
                parts,
            } => {
                self.advance_completing_to_object_committed(
                    &session, &s3_store, store_id, gen_id, &parts,
                )
                .await?;
                session
            }
        };

        // Phase B: Authoritative publication (`object_committed -> published`).
        self.publish_object_committed_session(caller, &session)
            .await
    }

    async fn advance_completing_to_object_committed(
        &self,
        session: &UploadSessionRow,
        s3_store: &S3EncryptedBlobStore,
        store_id: StoreId,
        gen_id: u32,
        parts: &[CompletedPart],
    ) -> Result<(), AppError> {
        let Some(ref s3_upload_id) = session.s3_upload_id else {
            return Err(AppError::Internal(anyhow::anyhow!(
                "completing session missing s3_upload_id"
            )));
        };

        match s3_store
            .s3_client()
            .complete_multipart_upload(&session.s3_key, s3_upload_id, parts)
            .await
        {
            Ok(out) => {
                let res = sqlx::query(
                    "UPDATE mcp.blob_uploads
                     SET status = 'object_committed',
                         s3_etag = $2,
                         updated_at = now()
                     WHERE id = $1 AND status = 'completing'",
                )
                .bind(session.id.as_uuid())
                .bind(&out.etag)
                .execute(self.pools.main_pool())
                .await
                .map_err(AppError::from_sqlx)?;
                if res.rows_affected() == 0 {
                    return self.verify_concurrent_complete_transition(session.id).await;
                }
                Ok(())
            }
            Err(s3_err) if s3_err.is_no_such_upload() => {
                // Confirmed NoSuchUpload: reconcile strictly via authenticated 160B EOF footer!
                match self
                    .reconcile_completing_via_footer(session, s3_store, store_id, gen_id)
                    .await
                {
                    FooterReconcileOutcome::Matched { etag } => {
                        let res = sqlx::query(
                            "UPDATE mcp.blob_uploads
                             SET status = 'object_committed',
                                 s3_etag = COALESCE($2, s3_etag),
                                 updated_at = now()
                             WHERE id = $1 AND status = 'completing'",
                        )
                        .bind(session.id.as_uuid())
                        .bind(etag.as_deref())
                        .execute(self.pools.main_pool())
                        .await
                        .map_err(AppError::from_sqlx)?;
                        if res.rows_affected() == 0 {
                            return self.verify_concurrent_complete_transition(session.id).await;
                        }
                        Ok(())
                    }
                    FooterReconcileOutcome::ConfirmedAbsent => {
                        sqlx::query(
                            "UPDATE mcp.blob_uploads
                             SET status = 'abort_requested',
                                 updated_at = now()
                             WHERE id = $1 AND status = 'completing'",
                        )
                        .bind(session.id.as_uuid())
                        .execute(self.pools.main_pool())
                        .await
                        .map_err(AppError::from_sqlx)?;
                        Err(AppError::upload(
                            UploadErrorCode::UploadAborted,
                            "Multipart upload no longer exists in object storage.",
                        ))
                    }
                    FooterReconcileOutcome::Quarantine(reason) => {
                        tracing::error!(
                            upload_id = %session.id,
                            blob_id = %session.blob_id,
                            s3_key = %session.s3_key,
                            reason = %reason,
                            "CRITICAL: quarantined completing upload after authenticated EOF footer mismatch; leaving S3 object intact for forensic inspection"
                        );
                        if let Err(err) = sqlx::query(
                            "UPDATE mcp.blob_uploads
                             SET status = 'aborted',
                                 encrypted_dek = NULL,
                                 updated_at = now()
                             WHERE id = $1 AND status = 'completing'",
                        )
                        .bind(session.id.as_uuid())
                        .execute(self.pools.main_pool())
                        .await
                        {
                            tracing::warn!(upload_id = %session.id, error = %err, "failed to record upload state; sweeper will reconcile");
                        }
                        Err(AppError::Internal(anyhow::anyhow!(
                            "authenticated LCB2 EOF footer verification failed during completion reconciliation"
                        )))
                    }
                    FooterReconcileOutcome::Transient(reason) => {
                        tracing::warn!(
                            upload_id = %session.id,
                            reason = %reason,
                            "transient S3 failure during completing footer check; preserving completing status"
                        );
                        Err(AppError::ServiceUnavailable(
                            "Object storage temporarily unavailable during completion verification; please retry."
                                .to_string(),
                        ))
                    }
                }
            }
            Err(s3_err) if is_definite_complete_rejection(&s3_err) => {
                // Definite S3 4xx rejection (e.g. InvalidPart, EntityTooSmall, InvalidPartOrder;
                // excluding 404/NoSuchUpload and 429).
                tracing::warn!(
                    upload_id = %session.id,
                    error = %s3_err,
                    "definite S3 4xx error on CompleteMultipartUpload; transitioning to abort_requested"
                );
                if let Err(err) = sqlx::query(
                    "UPDATE mcp.blob_uploads
                     SET status = 'abort_requested',
                         updated_at = now()
                     WHERE id = $1 AND status = 'completing'",
                )
                .bind(session.id.as_uuid())
                .execute(self.pools.main_pool())
                .await
                {
                    tracing::warn!(upload_id = %session.id, error = %err, "failed to record upload state; sweeper will reconcile");
                }
                Err(AppError::upload(
                    UploadErrorCode::UploadConflict,
                    "Object storage rejected multipart completion.",
                ))
            }
            Err(s3_err) => {
                // Uncertain/transient S3 error (Transport body/reset after 200, Protocol, Signing,
                // 5xx, 429) -> MUST preserve `completing` so retry/sweeper reconciles via footer!
                tracing::warn!(
                    upload_id = %session.id,
                    error = %s3_err,
                    "ambiguous/transient S3 error on CompleteMultipartUpload; preserving completing status"
                );
                Err(AppError::ServiceUnavailable(
                    "Object storage completion status is uncertain; please retry.".to_string(),
                ))
            }
        }
    }

    async fn verify_concurrent_complete_transition(
        &self,
        upload_id: UploadUuid,
    ) -> Result<(), AppError> {
        let cur: Option<String> =
            sqlx::query_scalar("SELECT status FROM mcp.blob_uploads WHERE id = $1")
                .bind(upload_id.as_uuid())
                .fetch_optional(self.pools.main_pool())
                .await
                .map_err(AppError::from_sqlx)?;
        match cur.as_deref() {
            Some("object_committed" | "published") => Ok(()),
            Some("abort_requested" | "aborted") => Err(AppError::upload(
                UploadErrorCode::UploadAborted,
                "Upload session was aborted during completion.",
            )),
            _ => Err(AppError::ServiceUnavailable(
                "Upload completion state changed concurrently; please retry.".to_string(),
            )),
        }
    }

    async fn reconcile_completing_via_footer(
        &self,
        session: &UploadSessionRow,
        s3_store: &S3EncryptedBlobStore,
        expected_store_id: StoreId,
        expected_gen_id: u32,
    ) -> FooterReconcileOutcome {
        let Ok(total_size_bytes) = session.total_size_u64() else {
            return FooterReconcileOutcome::Quarantine("invalid total_size_bytes".to_string());
        };
        let Ok(blob_id) = session.blob_id_validated() else {
            return FooterReconcileOutcome::Quarantine("invalid blob_id".to_string());
        };
        let Some(ref expected_sha) = session.computed_sha256 else {
            return FooterReconcileOutcome::Quarantine("missing computed_sha256".to_string());
        };
        let Some(expected_ct_len) = lcb2_ciphertext_len(total_size_bytes) else {
            return FooterReconcileOutcome::Quarantine("ciphertext length overflow".to_string());
        };

        let range = format!(
            "bytes={}-{}",
            expected_ct_len - LCB2_FOOTER_BYTES,
            expected_ct_len - 1
        );
        let resp = match s3_store
            .s3_client()
            .get_object(&session.s3_key, Some(&range), None)
            .await
        {
            Ok(r) => r,
            Err(S3Error::NotFound { .. }) => return FooterReconcileOutcome::ConfirmedAbsent,
            Err(S3Error::RangeNotSatisfiable { message, .. }) => {
                return FooterReconcileOutcome::Quarantine(format!(
                    "S3 416 Range Not Satisfiable on EOF footer fetch: {message}"
                ));
            }
            Err(err) => return FooterReconcileOutcome::Transient(err.to_string()),
        };

        let Some(cr) = resp.content_range else {
            return FooterReconcileOutcome::Quarantine(
                "missing Content-Range header on EOF footer fetch".to_string(),
            );
        };
        if cr.total != expected_ct_len
            || cr.start != expected_ct_len - LCB2_FOOTER_BYTES
            || cr.end_inclusive != expected_ct_len - 1
        {
            return FooterReconcileOutcome::Quarantine(format!(
                "EOF footer Content-Range mismatch: got {cr:?}, expected total {expected_ct_len}"
            ));
        }
        if let Some(cl) = resp.content_length
            && cl != LCB2_FOOTER_BYTES
        {
            return FooterReconcileOutcome::Quarantine(format!(
                "EOF footer Content-Length {cl} != {LCB2_FOOTER_BYTES}"
            ));
        }
        let etag = resp.etag.clone();
        let footer_bytes = match resp.into_bytes_bounded(LCB2_FOOTER_BYTES as usize).await {
            Ok(b) => b,
            Err(S3Error::Transport(e)) => return FooterReconcileOutcome::Transient(e.to_string()),
            Err(e) => return FooterReconcileOutcome::Quarantine(e.to_string()),
        };
        if footer_bytes.len() != LCB2_FOOTER_BYTES as usize {
            return FooterReconcileOutcome::Quarantine(format!(
                "EOF footer truncated ({} bytes)",
                footer_bytes.len()
            ));
        }

        let footer = match open_lcb2_footer(&footer_bytes, s3_store.key_runtime(), blob_id) {
            Ok(f) => f,
            Err(e) => return FooterReconcileOutcome::Quarantine(format!("AEAD open failed: {e}")),
        };
        if footer.header.store_id != expected_store_id {
            return FooterReconcileOutcome::Quarantine("footer store_id mismatch".to_string());
        }
        if footer.header.gen_id != expected_gen_id {
            return FooterReconcileOutcome::Quarantine("footer gen_id mismatch".to_string());
        }
        if footer.header.blob_id != blob_id {
            return FooterReconcileOutcome::Quarantine("footer blob_id mismatch".to_string());
        }
        if footer.header.plaintext_len != total_size_bytes {
            return FooterReconcileOutcome::Quarantine(format!(
                "footer plaintext_len {} != expected {total_size_bytes}",
                footer.header.plaintext_len
            ));
        }
        if !footer.matches_sha256_hex(expected_sha) {
            return FooterReconcileOutcome::Quarantine(
                "footer plaintext_sha256 mismatch against computed_sha256".to_string(),
            );
        }

        FooterReconcileOutcome::Matched { etag }
    }

    async fn publish_object_committed_session(
        &self,
        caller: &MultipartCaller,
        session: &UploadSessionRow,
    ) -> Result<(UploadCompletion, UploadedFileResult), AppError> {
        let external_uri = session.external_uri();

        // Check under advisory lock whether a prior attempt already committed `vault.files`.
        {
            let mut tx = self
                .pools
                .main_pool()
                .begin()
                .await
                .map_err(AppError::from_sqlx)?;
            acquire_upload_advisory_lock(&mut tx, session.file_id).await?;

            let current_status: Option<String> =
                sqlx::query_scalar("SELECT status FROM mcp.blob_uploads WHERE id = $1 FOR UPDATE")
                    .bind(session.id.as_uuid())
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(AppError::from_sqlx)?;
            let current_status = current_status
                .as_deref()
                .map(parse_upload_status)
                .transpose()?;

            match current_status {
                Some(MultipartUploadStatus::Published) => {
                    tx.commit().await.map_err(AppError::from_sqlx)?;
                    let res = self
                        .fetch_published_file_result(
                            caller,
                            session.file_id,
                            session.replace_file_id,
                        )
                        .await?;
                    return Ok((UploadCompletion::AlreadyPublished, res));
                }
                Some(MultipartUploadStatus::ObjectCommitted) => {
                    let already_published: bool =
                        sqlx::query_scalar("SELECT mcp.check_file_published($1, $2)")
                            .bind(session.file_id.as_uuid())
                            .bind(&external_uri)
                            .fetch_one(&mut *tx)
                            .await
                            .map_err(AppError::from_sqlx)?;
                    if already_published {
                        sqlx::query(
                            "UPDATE mcp.blob_uploads
                             SET status = 'published',
                                 encrypted_dek = NULL,
                                 updated_at = now()
                             WHERE id = $1 AND status = 'object_committed'",
                        )
                        .bind(session.id.as_uuid())
                        .execute(&mut *tx)
                        .await
                        .map_err(AppError::from_sqlx)?;
                        tx.commit().await.map_err(AppError::from_sqlx)?;
                        let res = self
                            .fetch_published_file_result(
                                caller,
                                session.file_id,
                                session.replace_file_id,
                            )
                            .await?;
                        return Ok((UploadCompletion::Created, res));
                    }
                    tx.commit().await.map_err(AppError::from_sqlx)?;
                }
                _ => {
                    return Err(AppError::upload(
                        UploadErrorCode::UploadAborted,
                        "Upload session is no longer publishable.",
                    ));
                }
            }
        }

        let store_name = session.store_name_validated()?;
        let blob_id = session.blob_id_validated()?;
        let total_size_bytes = session.total_size_u64()?;
        let Some(ref computed_sha) = session.computed_sha256 else {
            return Err(AppError::Internal(anyhow::anyhow!(
                "object_committed session missing computed_sha256"
            )));
        };
        let Some(ref resolved_mime) = session.resolved_mime_type else {
            return Err(AppError::Internal(anyhow::anyhow!(
                "object_committed session missing resolved_mime_type"
            )));
        };

        let reason = if session.reason.trim().is_empty() {
            "Multipart file upload".to_string()
        } else {
            session.reason.clone()
        };
        let write_ctx = TxContext::read_write(
            caller.user_id,
            caller.scopes.clone(),
            session.actor.clone(),
            Some(reason),
            self.pools.file_statement_timeout(),
        );

        let commit_res = commit_staged_upload_with_file_id(
            &self.pools,
            &write_ctx,
            CommitUploadParams {
                is_secret: session.is_secret,
                destination: crate::upload::UploadDestination::Existing(session.document_id),
                filename: session.filename.clone(),
                description: session.description.clone(),
                mime_type: resolved_mime.clone(),
                allow_db_mime_autodetect: false,
                replace_file_id: session.replace_file_id,
            },
            StagedUpload::Blob {
                blob_ref: BlobRef::StoreV1 {
                    store: store_name,
                    blob_id,
                },
                sha256_hex: computed_sha.clone(),
                size_bytes: total_size_bytes,
            },
            Some(session.file_id),
        )
        .await;

        match commit_res {
            Ok(uploaded) => {
                if let Err(err) = sqlx::query(
                    "UPDATE mcp.blob_uploads
                     SET status = 'published',
                         encrypted_dek = NULL,
                         updated_at = now()
                     WHERE id = $1 AND status = 'object_committed'",
                )
                .bind(session.id.as_uuid())
                .execute(self.pools.main_pool())
                .await
                {
                    // `vault.files` is already committed; sweeper / next retry will reconcile via
                    // `mcp.check_file_published == true` and never delete the blob.
                    tracing::warn!(
                        upload_id = %session.id,
                        file_id = %session.file_id,
                        error = %err,
                        "failed marking published after vault.files commit; sweeper will reconcile"
                    );
                }
                tracing::info!(
                    upload_id = %session.id,
                    file_id = %uploaded.file_id,
                    document_id = %uploaded.document_id,
                    store = %session.store_name,
                    size_bytes = uploaded.size_bytes,
                    "published durable S3 multipart upload"
                );
                Ok((UploadCompletion::Created, uploaded))
            }
            Err(pub_err) => {
                if is_definite_business_rejection(&pub_err) {
                    // Definite business rejection (e.g. document archived, write access revoked,
                    // replace target missing, duplicate file). Under advisory lock, verify
                    // `mcp.check_file_published == false` before durably committing
                    // `abort_requested` (leaving actual S3 deletion to sweeper / cleanup).
                    let mut is_pub = false;
                    // Preserve the publish outcome even if recording it requires a later retry.
                    let recorded = async {
                        let mut tx = self.pools.main_pool().begin().await?;
                        acquire_upload_advisory_lock(&mut tx, session.file_id).await?;
                        is_pub = sqlx::query_scalar::<_, bool>(
                            "SELECT mcp.check_file_published($1, $2)",
                        )
                        .bind(session.file_id.as_uuid())
                        .bind(&external_uri)
                        .fetch_one(&mut *tx)
                        .await?;
                        let update = if is_pub {
                            "UPDATE mcp.blob_uploads
                             SET status = 'published', encrypted_dek = NULL, updated_at = now()
                             WHERE id = $1 AND status = 'object_committed'"
                        } else {
                            "UPDATE mcp.blob_uploads
                             SET status = 'abort_requested', updated_at = now()
                             WHERE id = $1 AND status = 'object_committed'"
                        };
                        sqlx::query(update)
                            .bind(session.id.as_uuid())
                            .execute(&mut *tx)
                            .await?;
                        tx.commit().await?;
                        Ok::<(), AppError>(())
                    }
                    .await;
                    if let Err(err) = recorded {
                        tracing::warn!(upload_id = %session.id, error = %err,
                            "failed to record multipart outcome; sweeper will reconcile");
                    }
                    if is_pub
                        && let Ok(res) = self
                            .fetch_published_file_result(
                                caller,
                                session.file_id,
                                session.replace_file_id,
                            )
                            .await
                            .inspect_err(|err| {
                                tracing::warn!(upload_id = %session.id, error = %err,
                                        "failed to load already published file");
                            })
                    {
                        return Ok((UploadCompletion::Created, res));
                    }
                }
                // Uncertain DB error preserves `object_committed` so retry / sweeper reconciles.
                Err(pub_err)
            }
        }
    }

    async fn fetch_published_file_result(
        &self,
        caller: &MultipartCaller,
        file_id: FileUuid,
        replace_file_id: Option<FileUuid>,
    ) -> Result<UploadedFileResult, AppError> {
        let tx_ctx = self.upload_context(caller);
        self.pools
            .with_user_tx(&tx_ctx, move |tx| {
                Box::pin(async move {
                    let row = sqlx::query(
                        "SELECT
                           f.id,
                           f.document_id,
                           m.space,
                           f.filename,
                           f.description,
                           f.mime_type,
                           COALESCE(f.external_size_bytes, f.size_bytes::BIGINT, 0) AS size_bytes,
                           f.checksum,
                           f.external_uri,
                           f.created_by,
                           f.created_at
                         FROM vault.files f
                         CROSS JOIN LATERAL context.vault_parent_document_meta(f.document_id, false) m
                         WHERE f.id = $1",
                    )
                    .bind(file_id.as_uuid())
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;
                    let Some(row) = row else {
                        return Err(AppError::NotFound("Published file not found.".to_string()));
                    };
                    let size_i64: i64 = row.get("size_bytes");
                    Ok(UploadedFileResult {
                        file_id: row.entity_uuid("id")?,
                        document_id: row.entity_uuid("document_id")?,
                        space: row.validated("space")?,
                        filename: row.get("filename"),
                        description: row.get("description"),
                        mime_type: row.get("mime_type"),
                        size_bytes: size_i64.max(0) as u64,
                        checksum: row.validated("checksum")?,
                        storage: FileStorageKind::Blob,
                        external_uri: row.get("external_uri"),
                        replaced_file_id: replace_file_id,
                        created_by: row.get("created_by"),
                        created_at: row.timestamp("created_at"),
                    })
                })
            })
            .await
    }

    /// 5. `DELETE .../multipart/{upload_id}`: abort an `initializing` or `open` session.
    ///
    /// Returns `409 COMPLETION_IN_PROGRESS` on `completing`, `409 ALREADY_COMMITTED` on
    /// `object_committed`/`published`, and idempotent `204 No Content` on `abort_requested`/`aborted`.
    pub async fn abort_upload(
        &self,
        caller: &MultipartCaller,
        upload_id: UploadUuid,
    ) -> Result<(), AppError> {
        let access = self.load_session_access(caller, upload_id).await?;
        if matches!(
            access.status,
            MultipartUploadStatus::Initializing | MultipartUploadStatus::Open
        ) {
            self.verify_live_write_authz(caller, access.document_id, None)
                .await?;
        } else {
            self.verify_live_read_authz(caller, access.document_id)
                .await?;
        }

        let cleanup_target: Option<(String, String, Option<String>)> = {
            let mut tx = self
                .pools
                .main_pool()
                .begin()
                .await
                .map_err(AppError::from_sqlx)?;
            let row = sqlx::query(
                "SELECT
                   user_id,
                   capability_token_hash,
                   status,
                   store_name,
                   s3_key,
                   s3_upload_id,
                   (expires_at <= now()) AS is_expired
                 FROM mcp.blob_uploads
                 WHERE id = $1
                 FOR UPDATE",
            )
            .bind(upload_id.as_uuid())
            .fetch_optional(&mut *tx)
            .await
            .map_err(AppError::from_sqlx)?;
            let Some(row) = row else {
                return Err(AppError::NotFound("Upload session not found.".to_string()));
            };
            let row_user_id: Uuid = row.get("user_id");
            if row_user_id != caller.user_id.as_uuid() {
                return Err(AppError::NotFound("Upload session not found.".to_string()));
            }
            if let Some(ref caller_hash) = caller.capability_token_hash {
                let stored: Option<Vec<u8>> = row.get("capability_token_hash");
                let ok = stored
                    .as_deref()
                    .is_some_and(|h| h.len() == 32 && bool::from(h.ct_eq(caller_hash)));
                if !ok {
                    return Err(AppError::NotFound("Upload session not found.".to_string()));
                }
                let is_expired: bool = row.get("is_expired");
                if is_expired {
                    return Err(AppError::Gone("Upload session has expired.".to_string()));
                }
            }

            let raw_status: String = row.get("status");
            let status = parse_upload_status(&raw_status)?;
            match status {
                MultipartUploadStatus::Initializing | MultipartUploadStatus::Open => {
                    // Clear ONLY the 3 nullable lease columns while preserving `in_flight_lease_epoch`.
                    sqlx::query(
                        "UPDATE mcp.blob_uploads
                         SET status = 'abort_requested',
                             in_flight_part = NULL,
                             in_flight_attempt_id = NULL,
                             in_flight_until = NULL,
                             updated_at = now()
                         WHERE id = $1 AND status IN ('initializing', 'open')",
                    )
                    .bind(upload_id.as_uuid())
                    .execute(&mut *tx)
                    .await
                    .map_err(AppError::from_sqlx)?;
                    tx.commit().await.map_err(AppError::from_sqlx)?;
                    Some((
                        row.get("store_name"),
                        row.get("s3_key"),
                        row.get("s3_upload_id"),
                    ))
                }
                MultipartUploadStatus::Completing => {
                    return Err(AppError::upload(
                        UploadErrorCode::CompletionInProgress,
                        "Upload completion is currently in progress and cannot be aborted.",
                    ));
                }
                MultipartUploadStatus::ObjectCommitted | MultipartUploadStatus::Published => {
                    return Err(AppError::upload(
                        UploadErrorCode::AlreadyCommitted,
                        "Upload has already been committed and cannot be aborted.",
                    ));
                }
                MultipartUploadStatus::AbortRequested | MultipartUploadStatus::Aborted => None,
            }
        };

        // Best-effort immediate S3 AbortMultipartUpload; on failure, `abort_requested` stays
        // durable for the background sweeper to finish cleanup.
        if let Some((store_name_str, s3_key, s3_upload_id)) = cleanup_target {
            let s3_cleaned = match s3_upload_id {
                None => true,
                Some(ref uid) => {
                    if let Some(ref registry) = self.registry
                        && let Ok(store_name) = StoreName::try_new(&store_name_str)
                        && let Some(s3_store) = registry.s3_store(&store_name)
                    {
                        s3_store
                            .s3_client()
                            .abort_multipart_upload(&s3_key, uid)
                            .await
                            .is_ok()
                    } else {
                        false
                    }
                }
            };
            if s3_cleaned
                && let Err(err) = sqlx::query(
                    "UPDATE mcp.blob_uploads
                     SET status = 'aborted',
                         encrypted_dek = NULL,
                         updated_at = now()
                     WHERE id = $1 AND status = 'abort_requested'",
                )
                .bind(upload_id.as_uuid())
                .execute(self.pools.main_pool())
                .await
            {
                tracing::warn!(upload_id = %upload_id, error = %err, "failed to record upload state; sweeper will reconcile");
            }
        }

        Ok(())
    }
}

pub async fn load_session_access(
    service: &FileTransfers,
    caller: &MultipartCaller,
    upload_id: UploadUuid,
) -> Result<SessionAccessRow, AppError> {
    service.load_session_access(caller, upload_id).await
}

pub async fn verify_live_write_authz(
    service: &FileTransfers,
    caller: &MultipartCaller,
    document_id: DocumentUuid,
    replace_file_id: Option<FileUuid>,
) -> Result<(), AppError> {
    service
        .verify_live_write_authz(caller, document_id, replace_file_id)
        .await
}

pub async fn reconcile_completing_via_footer(
    service: &FileTransfers,
    session: &UploadSessionRow,
    s3_store: &S3EncryptedBlobStore,
    expected_store_id: StoreId,
    expected_gen_id: u32,
) -> FooterReconcileOutcome {
    service
        .reconcile_completing_via_footer(session, s3_store, expected_store_id, expected_gen_id)
        .await
}
