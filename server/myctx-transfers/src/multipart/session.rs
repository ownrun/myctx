use std::sync::Arc;

use anyhow::Context as _;
use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use myctx_access::users::find_enabled_user;
use myctx_blobs::S3EncryptedBlobStore;
use myctx_blobs::uploads::{CompletedPart, FinishedUpload, ResumedUpload};
use myctx_caller::{Caller, ServiceError};
use myctx_db::{RowEntityUuid, RowTimestamp, RowValidated, from_sqlx};
use myctx_records::files::contents::{
    NewContents, PublishedUpload, UploadedFileResult, uploaded_file,
};
use myctx_records::files::place::{NewFileDetails, UploadPlace};
use myctx_records::quotas::check_upload;
use myctx_types::{
    AgentId, AuditReason, AuthScope, BlobPutResult, BlobRef, EffectiveScopes, MimeType,
    MultipartUploadStatus, RecordText, RecordUuid, SpaceName, StoreName, TokenHash, UploadUuid,
    UserId, VersionUuid,
};
use sqlx::Row as _;
use sqlx::types::Json;
use subtle::ConstantTimeEq as _;
use tracing::Instrument as _;
use uuid::Uuid;

use super::FileTransfers;
use super::UploadCompletion;
use super::types::{
    MultipartCaller, MultipartInitInput, MultipartInitResponse, MultipartStatusResponse,
    SessionAccessRow, UploadSessionRow, acquire_upload_advisory_lock, compute_multipart_framing,
    is_definite_business_rejection, load_completed_parts, parse_place, parse_session_row,
};
use crate::capability::UploadToken;
use crate::error::{UploadError, UploadErrorCode};
use crate::security::extract_and_validate_filename;
use crate::upload::commit_multipart_upload;

impl FileTransfers {
    /// Authenticate a `/u/{tok}/multipart/{upload_id}/*` request after `init`:
    /// hashes `tok` with SHA-256, compares constant-time against `capability_token_hash`,
    /// enforces `expires_at > now()`, and verifies the user is still enabled in `mcp.users_ro`.
    pub async fn authenticate_capability_session(
        &self,
        tok: &UploadToken,
        upload_id: UploadUuid,
    ) -> Result<MultipartCaller, ServiceError> {
        let provided_hash = tok.hash();
        let row = sqlx::query(
            "SELECT
               user_id,
               actor, agent_id, document_id IS NOT NULL AS attaches,
               capability_token_hash,
               created_at,
               (expires_at <= now()) AS is_expired
             FROM mcp.blob_uploads
             WHERE id = $1",
        )
        .bind(upload_id.as_uuid())
        .fetch_optional(self.pools.system())
        .await
        .map_err(from_sqlx)?;

        let Some(row) = row else {
            return Err(ServiceError::NotFound(
                "Upload session not found.".to_string(),
            ));
        };
        let stored_hash: Option<TokenHash> = row
            .try_get::<Option<[u8; 32]>, _>("capability_token_hash")
            .map_err(from_sqlx)?
            .map(TokenHash::from);
        if stored_hash != Some(provided_hash) {
            return Err(ServiceError::NotFound(
                "Upload session not found.".to_string(),
            ));
        }
        let is_expired: bool = row.get("is_expired");
        if is_expired {
            return Err(ServiceError::Ended(
                "Upload session has expired.".to_string(),
            ));
        }

        let created_at: Timestamp = row.timestamp("created_at");
        let user_id: UserId = row.entity_uuid("user_id")?;
        let Some(user) = find_enabled_user(&self.pools, user_id).await? else {
            return Err(ServiceError::NotAllowed(
                "User account is disabled.".to_string(),
            ));
        };
        if let Some(cutoff) = user.tokens_valid_after
            && created_at < cutoff
        {
            return Err(ServiceError::Ended(
                "Upload session has been revoked.".to_string(),
            ));
        }

        let mut scopes = vec![AuthScope::VaultRead, AuthScope::VaultWrite];
        if row.get("attaches") {
            scopes.extend([AuthScope::ContextRead, AuthScope::ContextWrite]);
        }
        let cap_scopes =
            EffectiveScopes::from_scopes(scopes).map_err(|e| ServiceError::Internal(e.into()))?;

        let agent_id: Option<AgentId> = row.opt_validated("agent_id")?;
        // An approval for an app that cannot be identified holds for one sign-in, and only the link knows which.
        // It lasts no longer than a link does by default.
        let link = self.links().get_upload(tok).await?;
        #[expect(
            clippy::disallowed_methods,
            reason = "the upload session holds who asks"
        )]
        let caller = Caller::new(
            user.user_id,
            cap_scopes.with_agent(agent_id),
            row.get::<String, _>("actor"),
        )
        .with_secret_client(link.and_then(|link| link.caller.secret_client().cloned()));
        Ok(MultipartCaller {
            caller,
            username: user.username,
            capability_token_hash: Some(provided_hash),
        })
    }

    async fn load_session_access(
        &self,
        caller: &MultipartCaller,
        upload_id: UploadUuid,
    ) -> Result<SessionAccessRow, ServiceError> {
        let row = sqlx::query(
            "SELECT
               user_id,
               document_id, replace_file_id, space, prefix, sensitive, details,
               capability_token_hash,
               status,
               (expires_at <= now()) AS is_expired,
               (status = 'published'
                 OR status = 'object_committed' AND mcp.check_file_published(file_id)) AS is_published
             FROM mcp.blob_uploads
             WHERE id = $1",
        )
        .bind(upload_id.as_uuid())
        .fetch_optional(self.pools.system())
        .await
        .map_err(from_sqlx)?;

        let Some(row) = row else {
            return Err(ServiceError::NotFound(
                "Upload session not found.".to_string(),
            ));
        };
        let access = SessionAccessRow {
            user_id: row.entity_uuid("user_id")?,
            place: parse_place(&row)?,
            capability_token_hash: row
                .try_get::<Option<[u8; 32]>, _>("capability_token_hash")
                .map_err(from_sqlx)?
                .map(TokenHash::from),
            status: row.validated("status")?,
            is_expired: row.get("is_expired"),
            is_published: row.get("is_published"),
        };

        if access.user_id != caller.caller.user_id() {
            return Err(ServiceError::NotFound(
                "Upload session not found.".to_string(),
            ));
        }
        if let Some(caller_hash) = caller.capability_token_hash {
            if access.capability_token_hash != Some(caller_hash) {
                return Err(ServiceError::NotFound(
                    "Upload session not found.".to_string(),
                ));
            }
            if access.is_expired {
                return Err(ServiceError::Ended(
                    "Upload session has expired.".to_string(),
                ));
            }
        }
        Ok(access)
    }

    async fn verify_live_write_authz(
        &self,
        caller: &MultipartCaller,
        place: &UploadPlace,
    ) -> Result<(), ServiceError> {
        place.preflight(&self.records, &caller.caller).await
    }

    /// A lost init response leaves the holder with only their original link.
    /// Recover the open session by digest, then repeat normal session authorization.
    pub(crate) async fn resume_link_init(
        &self,
        token: &UploadToken,
        declaration: [u8; 32],
    ) -> Result<MultipartInitResponse, UploadError> {
        let row = sqlx::query(
            "SELECT id,declaration_digest,chunks_per_part FROM mcp.blob_uploads
           WHERE capability_token_hash=$1 AND status<>'aborted'
             ORDER BY created_at DESC LIMIT 1",
        )
        .bind(token.hash().to_bytes())
        .fetch_optional(self.pools.system())
        .await?;
        let row =
            row.ok_or_else(|| ServiceError::NotFound("Upload link is invalid or expired.".into()))?;
        let id: UploadUuid = row.entity_uuid("id")?;
        let digest: Option<Vec<u8>> = row.get("declaration_digest");
        let chunks: i32 = row.get("chunks_per_part");
        let caller = self.authenticate_capability_session(token, id).await?;
        let status = self.get_status(&caller, id).await?;
        if digest.as_deref() != Some(declaration.as_slice())
            || status.status != MultipartUploadStatus::Open
        {
            return Err(ServiceError::Conflict(
                "The link already opened a different upload.".into(),
            )
            .into());
        }
        Ok(MultipartInitResponse {
            upload_id: id,
            version_id: status.version_id,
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
    ) -> Result<MultipartInitResponse, UploadError> {
        self.init_claimed_upload(caller, input, None).await
    }

    pub(crate) async fn init_claimed_upload(
        &self,
        caller: &MultipartCaller,
        input: MultipartInitInput,
        claim: Option<(Uuid, [u8; 32])>,
    ) -> Result<MultipartInitResponse, UploadError> {
        if caller.is_capability_link() != claim.is_some() {
            return Err(
                ServiceError::Conflict("Multipart link requires a current claim.".into()).into(),
            );
        }
        let Some(s3_store) = self.default_s3_store() else {
            return Err(UploadError::coded(
                UploadErrorCode::MultipartUnsupportedStore,
                "Resumable multipart upload requires an encrypted S3 default_store.",
            ));
        };

        let filename = extract_and_validate_filename(&input.filename)?;
        let description = RecordText::try_entered(input.description.expose().trim())?;
        let declared_mime_type = match input.declared_mime_type.as_deref() {
            Some(raw) if !raw.trim().is_empty() => {
                let norm = MimeType::from_header(raw).map_err(|_invalid| {
                    ServiceError::Invalid(
                        "Invalid mime_type format (expected lowercase type/subtype such as application/pdf)."
                            .to_string(),
                    )
                })?;
                Some(norm)
            }
            _ => None,
        };
        let expected_sha256 = input.expected_sha256;
        let actor = if caller.caller.actor().trim().is_empty() {
            "myctx-upload".to_string()
        } else {
            caller.caller.actor().trim().to_string()
        };
        let reason = AuditReason::parse_or_default(Some(&input.reason), "Multipart file upload")?;

        let framing =
            compute_multipart_framing(input.total_size_bytes, &self.options, s3_store.options())?;

        // Live preflight RLS, write permission, vault USAGE, and optional replace_file_id check.
        self.verify_live_write_authz(caller, &input.place).await?;
        check_upload(
            &self.records,
            &caller.caller,
            &input.place,
            filename.as_str(),
            description.as_ref().expose(),
            input.total_size_bytes,
        )
        .await?;

        let upload_id = UploadUuid::now_v7();
        let file_id = VersionUuid::now_v7();
        let description = input
            .place
            .store_description(description, file_id, self.pools.keys())?;
        let saved = s3_store.new_upload(&framing)?;

        let ttl = jiff::SignedDuration::try_from(self.options.multipart_session_ttl)
            .unwrap_or(jiff::SignedDuration::from_hours(24));
        let expires_at = Timestamp::now() + ttl;
        let max_open = self.options.max_open_uploads_per_user as i64;

        // Serialize per-user quota check + `initializing` row insert BEFORE calling S3.
        let mut init_tx = self.pools.begin_system_tx().await.map_err(from_sqlx)?;
        sqlx::query(
            "SELECT pg_advisory_xact_lock(
               hashtextextended('myctx:blob_uploads_quota:' || $1::text, 0)
             )",
        )
        .bind(caller.caller.user_id().as_uuid().to_string())
        .execute(&mut *init_tx)
        .await
        .map_err(from_sqlx)?;

        // Reclaim any stale `initializing` row (> 60s) holding this capability token hash so a
        // dropped/crashed `init` never deadlocks `/u/{tok}` with 23505 until the hourly sweeper.
        if let Some(cap_hash) = caller.capability_token_hash {
            sqlx::query(
                "UPDATE mcp.blob_uploads
                 SET status = 'aborted',
                     encrypted_dek = NULL,
                     updated_at = now()
                 WHERE capability_token_hash = $1
                   AND status = 'initializing'
                   AND updated_at < now() - interval '60 seconds'",
            )
            .bind(cap_hash.to_bytes())
            .execute(&mut *init_tx)
            .await
            .map_err(from_sqlx)?;
        }

        let active_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*)
             FROM mcp.blob_uploads
             WHERE user_id = $1
               AND status IN ('initializing', 'open', 'completing', 'object_committed')
               AND (status <> 'open' OR expires_at > now())",
        )
        .bind(caller.caller.user_id().as_uuid())
        .fetch_one(&mut *init_tx)
        .await
        .map_err(from_sqlx)?;

        if active_count >= max_open {
            return Err(UploadError::coded(
                UploadErrorCode::TooManyOpenUploads,
                format!(
                    "Maximum open multipart uploads ({max_open}) reached; complete or cancel an existing upload first."
                ),
            ));
        }

        let (space, prefix, sensitive, details) = match &input.place {
            UploadPlace::New {
                space,
                prefix,
                sensitive,
                details,
                ..
            } => (
                space.as_ref().map(SpaceName::as_str),
                prefix.as_str(),
                *sensitive,
                (*details != NewFileDetails::default()).then_some(Json(details)),
            ),
            UploadPlace::Replace { .. } => (None, "", false, None),
        };
        sqlx::query(
            "INSERT INTO mcp.blob_uploads (
               id, file_id, user_id, actor, document_id, replace_file_id, capability_token_hash,
               store_name, store_id, blob_id, s3_key, s3_upload_id,
               chunks_per_part, gen_id, gen_commitment, encrypted_dek,
               filename, description, sealed_description, declared_mime_type, reason,
               total_size_bytes, part_size_bytes, total_parts,
               next_part_number, expected_sha256, status, expires_at, agent_id, sensitive,
               space, prefix, details
             ) VALUES (
               $1, $2, $3, $4, $5, $6, $7,
               $8, $9, $10, $11, NULL,
               $12, $13, $14, $15,
               $16, $17, $29, $18, $19,
               $20, $21, $22,
               1, $23, 'initializing', $24, $25, $26,
               $27, $28, coalesce($30, '{}'::jsonb)
             )",
        )
        .bind(upload_id.as_uuid())
        .bind(file_id.as_uuid())
        .bind(caller.caller.user_id().as_uuid())
        .bind(&actor)
        .bind(input.place.attach_to().map(RecordUuid::into_uuid))
        .bind(input.place.replaced_version().map(VersionUuid::into_uuid))
        .bind(caller.capability_token_hash.map(TokenHash::to_bytes))
        .bind(s3_store.store_name().as_str())
        .bind(saved.store_id.as_uuid())
        .bind(saved.blob_id.as_uuid())
        .bind(&saved.s3_key)
        .bind(i32::try_from(saved.chunks_per_part).context("chunks_per_part")?)
        .bind(i64::from(saved.gen_id.get()))
        .bind(saved.gen_commitment.as_hex())
        .bind(saved.encrypted_dek.as_deref())
        .bind(filename.as_str())
        .bind(description.readable())
        .bind(declared_mime_type.as_ref().map(MimeType::as_str))
        .bind(reason.as_str())
        .bind(i64::try_from(saved.total_size_bytes).context("total_size_bytes")?)
        .bind(i64::try_from(saved.part_size_bytes).context("part_size_bytes")?)
        .bind(i32::try_from(saved.total_parts).context("total_parts")?)
        .bind(expected_sha256.as_ref().map(myctx_types::Sha256Hex::as_str))
        .bind(expires_at.to_sqlx())
        .bind(caller.caller.scopes().agent_id().map(AgentId::as_str))
        .bind(sensitive)
        .bind(space)
        .bind(prefix)
        .bind(description.sealed_bytes())
        .bind(details)
        .execute(&mut *init_tx)
        .await
        .map_err(|err| match err.as_database_error() {
            Some(refused) if refused.constraint() == Some("uq_mcp_blob_uploads_cap_hash") => {
                ServiceError::Conflict(
                    "An active upload session already exists for this upload link.".into(),
                )
            }
            _ => from_sqlx(err),
        })?;

        init_tx.commit().await.map_err(from_sqlx)?;

        // Call S3 CreateMultipartUpload outside any DB transaction.
        let s3_upload_id = match s3_store.start_upload(&saved).await {
            Ok(uid) => uid,
            Err(s3_err) => {
                tracing::error!(
                    upload_id = %upload_id,
                    store = %s3_store.store_name(),
                    error = %format!("{:#}", anyhow::Error::from(s3_err)),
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
                .execute(self.pools.system())
                .await
                {
                    tracing::warn!(
                        upload_id = %upload_id,
                        error = %db_err,
                        "failed marking initializing upload aborted after S3 CreateMultipartUpload failure"
                    );
                }
                return Err(ServiceError::Unavailable(
                    "Object storage failed to initiate multipart upload; please retry.".to_string(),
                )
                .into());
            }
        };

        // Stage outside SQL, then spend the claim and open the session atomically.
        // A lost COMMIT response must not abort an upload that actually opened.
        let opening = async {
            let mut tx = self.pools.begin_system_tx().await?;
            let owned = if let Some((ticket, _)) = claim {
                sqlx::query_scalar::<_, Option<bool>>("SELECT mcp.spend_multipart_link($1,$2,$3)")
                    .bind(caller.capability_token_hash.map(TokenHash::to_bytes))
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
                return Err(UploadError::coded(
                    UploadErrorCode::UploadAborted,
                    "Upload session was aborted during initialization.",
                ));
            }
            Ok(tx)
        }
        .await;
        let (result, commit_sent) = match opening {
            Ok(tx) => (tx.commit().await.map_err(UploadError::from), true),
            Err(err) => (Err(err), false),
        };
        if let Err(error) = result {
            // COMMIT can fail on the wire after PostgreSQL has opened the
            // session. Never abort S3 on an unknown commit outcome.
            match self
                .reconcile_open(upload_id, &s3_store, &saved.s3_key, &s3_upload_id)
                .await
            {
                Ok(true) => {}
                Ok(false) => return Err(error),
                Err(db_err) => {
                    // Before COMMIT we know this attempt cannot publish, even
                    // if the database is still unreachable during cleanup.
                    if !commit_sent
                        && let Err(err) = s3_store
                            .gc_store()
                            .abort_upload(&saved.s3_key, &s3_upload_id)
                            .await
                    {
                        tracing::warn!(%upload_id, error = %format!("{:#}", anyhow::Error::from(err)), "failed aborting unopened multipart upload");
                    }
                    return Err(db_err.into());
                }
            }
        }

        tracing::info!(
            upload_id = %upload_id,
            file_id = %file_id,
            place = ?input.place,
            store = %s3_store.store_name(),
            total_size_bytes = input.total_size_bytes,
            part_size_bytes = framing.part_size_bytes,
            total_parts = framing.total_parts,
            "initialized durable S3 multipart upload"
        );

        Ok(MultipartInitResponse {
            upload_id,
            version_id: file_id,
            document_id: input.place.attach_to(),
            store_name: s3_store.store_name().clone(),
            filename: filename.into_inner(),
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
    ) -> Result<bool, ServiceError> {
        let pending = sqlx::query(
            "UPDATE mcp.blob_uploads
             SET status='abort_requested',s3_upload_id=$2,capability_token_hash=NULL,updated_at=now()
             WHERE id=$1 AND status='initializing'",
        )
        .bind(upload_id.as_uuid())
        .bind(s3_id)
        .execute(self.pools.system())
        .await.map_err(from_sqlx)?
        .rows_affected()
            == 1;
        if !pending {
            let observed =
                sqlx::query("SELECT status, s3_upload_id FROM mcp.blob_uploads WHERE id = $1")
                    .bind(upload_id.as_uuid())
                    .fetch_optional(self.pools.system())
                    .await
                    .map_err(from_sqlx)?;
            if let Some(row) = observed {
                let status: MultipartUploadStatus = row.validated("status")?;
                let saved: Option<String> = row.get("s3_upload_id");
                if let Some(saved) = saved {
                    // A committed session (or its own cleanup) owns the object.
                    return Ok(status == MultipartUploadStatus::Open && saved == s3_id);
                }
            }
            // A cancellation or stale initialization cleanup may have already
            // closed this row before S3 returned its ID.
        }
        if let Err(err) = store.gc_store().abort_upload(key, s3_id).await {
            tracing::warn!(%upload_id, error = %format!("{:#}", anyhow::Error::from(err)), "failed aborting unopened multipart upload");
        } else if pending {
            sqlx::query(
                "UPDATE mcp.blob_uploads SET status='aborted',encrypted_dek=NULL,updated_at=now()
                 WHERE id=$1 AND status='abort_requested'",
            )
            .bind(upload_id.as_uuid())
            .execute(self.pools.system())
            .await
            .map_err(from_sqlx)?;
        }
        Ok(false)
    }

    /// 3. `GET .../multipart/{upload_id}/status`: live authz + current session state and cursor.
    pub async fn get_status(
        &self,
        caller: &MultipartCaller,
        upload_id: UploadUuid,
    ) -> Result<MultipartStatusResponse, ServiceError> {
        let access = self.load_session_access(caller, upload_id).await?;
        // The person who made the upload sees how it ended, whatever happened to the place.
        if !access.status.is_terminal() && !access.is_published {
            self.verify_live_write_authz(caller, &access.place).await?;
        }

        let row = sqlx::query(session_select_sql!("WHERE id = $1"))
            .bind(upload_id.as_uuid())
            .fetch_optional(self.pools.system())
            .await
            .map_err(from_sqlx)?;
        let Some(row) = row else {
            return Err(ServiceError::NotFound(
                "Upload session not found.".to_string(),
            ));
        };
        let session = parse_session_row(&row)?;
        if session.user_id != caller.caller.user_id() {
            return Err(ServiceError::NotFound(
                "Upload session not found.".to_string(),
            ));
        }
        if caller.is_capability_link() && session.is_expired {
            return Err(ServiceError::Ended(
                "Upload session has expired.".to_string(),
            ));
        }

        let total_size_bytes = session.upload.total_size_bytes;
        let part_size_bytes = session.upload.part_size_bytes;
        let total_parts = session.upload.total_parts;
        let next_part_number = session.next_part_number;
        let uploaded_bytes = session.uploaded_bytes();
        let active_in_flight = if session.lease_active {
            session.in_flight_part.and_then(|p| u32::try_from(p).ok())
        } else {
            None
        };

        Ok(MultipartStatusResponse {
            upload_id: session.id,
            version_id: session.version_id,
            document_id: session.place.attach_to(),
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
            computed_sha256: session.upload.computed_sha256,
            created_at: session.created_at,
            updated_at: session.updated_at,
            expires_at: session.expires_at,
        })
    }

    /// 4. `POST .../multipart/{upload_id}/complete`: durable completion state machine
    ///    (`open -> completing -> object_committed -> published`), returning `201 Created` on
    ///    publication or idempotent `200 OK` if already `published`.
    ///
    ///    Once the upload is `completing`, it goes on also if the caller drops the future, for example because
    ///    the user closed the page.
    pub async fn complete_upload(
        self: &Arc<Self>,
        caller: &MultipartCaller,
        upload_id: UploadUuid,
    ) -> Result<(UploadCompletion, UploadedFileResult), UploadError> {
        let access = self.load_session_access(caller, upload_id).await?;
        if !access.is_published {
            self.verify_live_write_authz(caller, &access.place).await?;
        }

        // Brief FOR UPDATE transition step. `claim` makes the upload `completing` when it is committed.
        let (claim, session, upload, parts) = {
            let mut tx = self.pools.begin_system_tx().await.map_err(from_sqlx)?;
            let row = sqlx::query(session_select_sql!("WHERE id = $1 FOR UPDATE"))
                .bind(upload_id.as_uuid())
                .fetch_optional(&mut *tx)
                .await
                .map_err(from_sqlx)?;
            let Some(row) = row else {
                return Err(ServiceError::NotFound("Upload session not found.".to_string()).into());
            };
            let mut session = parse_session_row(&row)?;
            if session.user_id != caller.caller.user_id() {
                return Err(ServiceError::NotFound("Upload session not found.".to_string()).into());
            }
            if let Some(caller_hash) = caller.capability_token_hash {
                if session.capability_token_hash != Some(caller_hash) {
                    return Err(
                        ServiceError::NotFound("Upload session not found.".to_string()).into(),
                    );
                }
                if session.is_expired {
                    return Err(
                        ServiceError::Ended("Upload session has expired.".to_string()).into(),
                    );
                }
            }

            match session.status {
                MultipartUploadStatus::Published => {
                    // The answer takes a connection of its own.
                    tx.commit().await.map_err(from_sqlx)?;
                    return Ok((
                        UploadCompletion::AlreadyPublished,
                        self.fetch_published_file_result(caller, &session).await?,
                    ));
                }
                MultipartUploadStatus::Initializing => {
                    return Err(UploadError::coded(
                        UploadErrorCode::UploadInitializing,
                        "Upload session is still initializing.",
                    ));
                }
                MultipartUploadStatus::AbortRequested | MultipartUploadStatus::Aborted => {
                    return Err(UploadError::coded(
                        UploadErrorCode::UploadAborted,
                        "Upload session has been aborted.",
                    ));
                }
                MultipartUploadStatus::ObjectCommitted => {
                    // Publishing locks the row again. If it is dropped, the next attempt can do it at once.
                    tx.commit().await.map_err(from_sqlx)?;
                    return self
                        .publish_object_committed_session(caller, &session)
                        .await;
                }
                MultipartUploadStatus::Completing => {
                    if !session.is_stale_15m {
                        return Err(UploadError::coded(
                            UploadErrorCode::CompletionInProgress,
                            "Upload completion is already in progress.",
                        ));
                    }
                    let upload = self.resume_session_upload(&session, false)?;
                    let claimed = sqlx::query(
                        "UPDATE mcp.blob_uploads SET updated_at = now() WHERE id = $1 RETURNING updated_at",
                    )
                    .bind(upload_id.as_uuid())
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(from_sqlx)?;
                    session.updated_at = claimed.timestamp("updated_at");
                    let parts = load_completed_parts(&mut *tx, upload_id).await?;
                    (tx, session, upload, parts)
                }
                MultipartUploadStatus::Open => {
                    if session.is_expired {
                        return Err(
                            ServiceError::Ended("Upload session has expired.".to_string()).into(),
                        );
                    }
                    if session.in_flight_part.is_some() && session.lease_active {
                        return Err(UploadError::coded(
                            UploadErrorCode::PartInFlight,
                            "A part upload is currently in flight; wait for it to finish before completing.",
                        ));
                    }
                    let total_parts = session.upload.total_parts;
                    let next_part = session.next_part_number;
                    if next_part != total_parts + 1 {
                        return Err(UploadError::coded_with_details(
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

                    let upload = self.resume_session_upload(&session, true)?;

                    let Some(ref computed_sha) = session.upload.computed_sha256 else {
                        return Err(ServiceError::Internal(anyhow::anyhow!(
                            "complete upload missing computed_sha256"
                        ))
                        .into());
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
                        .map_err(from_sqlx)?;
                        tx.commit().await.map_err(from_sqlx)?;
                        return Err(UploadError::coded(
                            UploadErrorCode::ChecksumMismatch,
                            "Uploaded content SHA-256 does not match expected_sha256.",
                        ));
                    }

                    let parts = load_completed_parts(&mut *tx, upload_id).await?;
                    if parts.len() != total_parts as usize {
                        return Err(ServiceError::Internal(anyhow::anyhow!(
                            "part table count {} does not match total_parts {total_parts}",
                            parts.len()
                        ))
                        .into());
                    }

                    let claimed = sqlx::query(
                        "UPDATE mcp.blob_uploads
                         SET status = 'completing',
                             in_flight_part = NULL,
                             in_flight_attempt_id = NULL,
                             in_flight_until = NULL,
                             updated_at = now()
                         WHERE id = $1 AND status = 'open'
                         RETURNING updated_at",
                    )
                    .bind(upload_id.as_uuid())
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(from_sqlx)?;
                    session.updated_at = claimed.timestamp("updated_at");

                    (tx, session, upload, parts)
                }
            }
        };

        // Dropping this future must not separate the claim from the work, or the upload would be
        // `completing` for 15 minutes with nobody working on it. A task runs to its end.
        let (answer, finished) = tokio::sync::oneshot::channel();
        let (transfers, caller) = (Arc::clone(self), caller.clone());
        tokio::spawn(
            async move {
                let result = async {
                    claim.commit().await.map_err(from_sqlx)?;
                    transfers
                        .advance_completing_to_object_committed(&session, &upload, &parts)
                        .await?;
                    // Phase B: Authoritative publication (`object_committed -> published`).
                    transfers
                        .publish_object_committed_session(&caller, &session)
                        .await
                }
                .await;
                if let Err(Err(err)) = answer.send(result) {
                    tracing::warn!(
                        upload_id = %upload_id,
                        error = %format!("{:#}", anyhow::Error::from(err)),
                        "failed to finish an upload whose request had ended"
                    );
                }
            }
            .in_current_span(),
        );
        finished
            .await
            .context("the task that finishes the upload stopped")
            .map_err(ServiceError::Internal)?
    }

    async fn advance_completing_to_object_committed(
        &self,
        session: &UploadSessionRow,
        upload: &ResumedUpload,
        parts: &[CompletedPart],
    ) -> Result<(), UploadError> {
        match upload.finish(parts).await {
            FinishedUpload::NotStarted => Err(ServiceError::Internal(anyhow::anyhow!(
                "completing session missing s3_upload_id"
            ))
            .into()),
            FinishedUpload::Stored { etag } => {
                let res = sqlx::query(
                    "UPDATE mcp.blob_uploads
                     SET status = 'object_committed',
                         s3_etag = COALESCE($2, s3_etag),
                         updated_at = now()
                     WHERE id = $1 AND status = 'completing'",
                )
                .bind(session.id.as_uuid())
                .bind(etag.as_deref())
                .execute(self.pools.system())
                .await
                .map_err(from_sqlx)?;
                if res.rows_affected() == 0 {
                    return self.verify_concurrent_complete_transition(session.id).await;
                }
                Ok(())
            }
            FinishedUpload::Absent => {
                sqlx::query(
                    "UPDATE mcp.blob_uploads
                     SET status = 'abort_requested',
                         updated_at = now()
                     WHERE id = $1 AND status = 'completing'",
                )
                .bind(session.id.as_uuid())
                .execute(self.pools.system())
                .await
                .map_err(from_sqlx)?;
                Err(UploadError::coded(
                    UploadErrorCode::UploadAborted,
                    "Multipart upload no longer exists in object storage.",
                ))
            }
            FinishedUpload::Damaged(reason) => {
                tracing::error!(
                    upload_id = %session.id,
                    blob_id = %session.upload.blob_id,
                    s3_key = %session.upload.s3_key,
                    reason = %format!("{reason:#}"),
                    "CRITICAL: the check of a completed S3 object failed; copy the object to inspect it, because gc-blobs deletes it after the grace period"
                );
                if let Err(err) = sqlx::query(
                    "UPDATE mcp.blob_uploads
                     SET status = 'aborted',
                         encrypted_dek = NULL,
                         updated_at = now()
                     WHERE id = $1 AND status = 'completing'",
                )
                .bind(session.id.as_uuid())
                .execute(self.pools.system())
                .await
                {
                    tracing::warn!(upload_id = %session.id, error = %err, "failed to record upload state; sweeper will reconcile");
                }
                Err(ServiceError::Internal(anyhow::anyhow!(
                    "authenticated LCB2 EOF footer verification failed during completion reconciliation"
                ))
                .into())
            }
            FinishedUpload::Unchecked(s3_err) => {
                tracing::warn!(
                    upload_id = %session.id,
                    error = %format!("{:#}", anyhow::Error::from(s3_err)),
                    "transient S3 failure during completing footer check"
                );
                self.reopen_completing_session(session).await;
                Err(ServiceError::Unavailable(
                    "Object storage temporarily unavailable during completion verification; please retry."
                        .to_string(),
                )
                .into())
            }
            FinishedUpload::NotFinished(s3_err) => {
                tracing::warn!(
                    upload_id = %session.id,
                    error = %format!("{:#}", anyhow::Error::from(s3_err)),
                    "S3 did not complete the upload"
                );
                self.reopen_completing_session(session).await;
                Err(ServiceError::Unavailable(
                    "Object storage could not complete the upload; please retry.".to_string(),
                )
                .into())
            }
            FinishedUpload::Rejected(s3_err) => {
                tracing::warn!(
                    upload_id = %session.id,
                    error = %format!("{:#}", anyhow::Error::from(s3_err)),
                    "S3 can never join these parts; transitioning to abort_requested"
                );
                if let Err(err) = sqlx::query(
                    "UPDATE mcp.blob_uploads
                     SET status = 'abort_requested',
                         updated_at = now()
                     WHERE id = $1 AND status = 'completing'",
                )
                .bind(session.id.as_uuid())
                .execute(self.pools.system())
                .await
                {
                    tracing::warn!(upload_id = %session.id, error = %err, "failed to record upload state; sweeper will reconcile");
                }
                Err(UploadError::coded(
                    UploadErrorCode::UploadConflict,
                    "Object storage rejected multipart completion.",
                ))
            }
            FinishedUpload::Uncertain(s3_err) => {
                tracing::warn!(
                    upload_id = %session.id,
                    error = %format!("{:#}", anyhow::Error::from(s3_err)),
                    "ambiguous/transient S3 error on CompleteMultipartUpload; preserving completing status"
                );
                Err(ServiceError::Unavailable(
                    "Object storage completion status is uncertain; please retry.".to_string(),
                )
                .into())
            }
        }
    }

    /// So that the user can try again or cancel at once. If it fails, or another attempt took over
    /// meanwhile, the upload stays `completing`, and is free again 15 minutes after the last attempt.
    /// `session.status` is the one before this attempt.
    async fn reopen_completing_session(&self, session: &UploadSessionRow) {
        // The error says nothing about an earlier attempt without a clear answer, which may have stored
        // the file. A store that is read-only since then can still finish a `completing` upload.
        if session.status != MultipartUploadStatus::Open {
            return;
        }
        if let Err(err) = sqlx::query(
            "UPDATE mcp.blob_uploads
             SET status = 'open',
                 updated_at = now()
             WHERE id = $1 AND status = 'completing' AND updated_at = $2",
        )
        .bind(session.id.as_uuid())
        .bind(session.updated_at.to_sqlx())
        .execute(self.pools.system())
        .await
        {
            tracing::warn!(upload_id = %session.id, error = %err, "failed to open the upload again");
        }
    }

    async fn verify_concurrent_complete_transition(
        &self,
        upload_id: UploadUuid,
    ) -> Result<(), UploadError> {
        let cur = sqlx::query("SELECT status FROM mcp.blob_uploads WHERE id = $1")
            .bind(upload_id.as_uuid())
            .fetch_optional(self.pools.system())
            .await
            .map_err(from_sqlx)?
            .map(|row| row.validated::<MultipartUploadStatus>("status"))
            .transpose()?;
        match cur {
            Some(MultipartUploadStatus::ObjectCommitted | MultipartUploadStatus::Published) => {
                Ok(())
            }
            Some(MultipartUploadStatus::AbortRequested | MultipartUploadStatus::Aborted) => {
                Err(UploadError::coded(
                    UploadErrorCode::UploadAborted,
                    "Upload session was aborted during completion.",
                ))
            }
            _ => Err(ServiceError::Unavailable(
                "Upload completion state changed concurrently; please retry.".to_string(),
            )
            .into()),
        }
    }

    async fn publish_object_committed_session(
        &self,
        caller: &MultipartCaller,
        session: &UploadSessionRow,
    ) -> Result<(UploadCompletion, UploadedFileResult), UploadError> {
        // Check under advisory lock whether a prior attempt already committed `context.record_versions`.
        {
            let mut tx = self.pools.begin_system_tx().await.map_err(from_sqlx)?;
            acquire_upload_advisory_lock(&mut tx, session.file_id).await?;

            let current_status =
                sqlx::query("SELECT status FROM mcp.blob_uploads WHERE id = $1 FOR UPDATE")
                    .bind(session.id.as_uuid())
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(from_sqlx)?
                    .map(|row| row.validated::<MultipartUploadStatus>("status"))
                    .transpose()?;

            match current_status {
                Some(MultipartUploadStatus::Published) => {
                    tx.commit().await.map_err(from_sqlx)?;
                    let res = self.fetch_published_file_result(caller, session).await?;
                    return Ok((UploadCompletion::AlreadyPublished, res));
                }
                Some(MultipartUploadStatus::ObjectCommitted) => {
                    let already_published: bool =
                        sqlx::query_scalar("SELECT mcp.check_file_published($1)")
                            .bind(session.file_id.as_uuid())
                            .fetch_one(&mut *tx)
                            .await
                            .map_err(from_sqlx)?;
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
                        .map_err(from_sqlx)?;
                        tx.commit().await.map_err(from_sqlx)?;
                        let res = self.fetch_published_file_result(caller, session).await?;
                        return Ok((UploadCompletion::Created, res));
                    }
                    tx.commit().await.map_err(from_sqlx)?;
                }
                _ => {
                    return Err(UploadError::coded(
                        UploadErrorCode::UploadAborted,
                        "Upload session is no longer publishable.",
                    ));
                }
            }
        }

        // The settings can have changed since S3 finished the object, and then nobody could open the file.
        self.resume_session_upload(session, false)?;

        let store_name = session.store_name.clone();
        let blob_id = session.upload.blob_id;
        let total_size_bytes = session.upload.total_size_bytes;
        let Some(ref computed_sha) = session.upload.computed_sha256 else {
            return Err(ServiceError::Internal(anyhow::anyhow!(
                "object_committed session missing computed_sha256"
            ))
            .into());
        };
        let Some(ref resolved_mime) = session.resolved_mime_type else {
            return Err(ServiceError::Internal(anyhow::anyhow!(
                "object_committed session missing resolved_mime_type"
            ))
            .into());
        };

        let reason = if session.reason.trim().is_empty() {
            "Multipart file upload".to_string()
        } else {
            session.reason.clone()
        };
        // The history names the app that started the upload.
        #[expect(
            clippy::disallowed_methods,
            reason = "the upload session holds the app"
        )]
        let publisher = caller
            .caller
            .with_actor(session.actor.clone())
            .with_reason(reason);

        let description = session
            .description
            .open(|sealed| self.pools.keys().open_upload(session.file_id, sealed))?;
        let commit_res = commit_multipart_upload(
            &self.pools,
            &self.signals,
            &publisher,
            NewContents {
                place: session.place.clone(),
                filename: session.filename.clone(),
                description,
                mime_type: resolved_mime.clone(),
            },
            BlobPutResult {
                blob_ref: BlobRef::StoreV1 {
                    store: store_name,
                    blob_id,
                },
                sha256_hex: computed_sha.clone(),
                size_bytes: total_size_bytes,
                stored_size_bytes: None,
            },
            session.file_id,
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
                .execute(self.pools.system())
                .await
                {
                    // `context.record_versions` is already committed; sweeper / next retry will reconcile via
                    // `mcp.check_file_published == true` and never delete the blob.
                    tracing::warn!(
                        upload_id = %session.id,
                        file_id = %session.file_id,
                        error = %err,
                        "failed marking published after context.record_versions commit; sweeper will reconcile"
                    );
                }
                tracing::info!(
                    upload_id = %session.id,
                    file_id = %uploaded.file_id,
                    document_id = ?uploaded.document_id,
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
                        let mut tx = self.pools.begin_system_tx().await.map_err(from_sqlx)?;
                        acquire_upload_advisory_lock(&mut tx, session.file_id).await?;
                        is_pub =
                            sqlx::query_scalar::<_, bool>("SELECT mcp.check_file_published($1)")
                                .bind(session.file_id.as_uuid())
                                .fetch_one(&mut *tx)
                                .await
                                .map_err(from_sqlx)?;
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
                            .await
                            .map_err(from_sqlx)?;
                        tx.commit().await.map_err(from_sqlx)?;
                        Ok::<(), ServiceError>(())
                    }
                    .await;
                    if let Err(err) = recorded {
                        tracing::warn!(upload_id = %session.id, error = %err,
                            "failed to record multipart outcome; sweeper will reconcile");
                    }
                    if is_pub
                        && let Ok(res) = self
                            .fetch_published_file_result(caller, session)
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
        session: &UploadSessionRow,
    ) -> Result<UploadedFileResult, ServiceError> {
        // The session was read before its version was known.
        let version: VersionUuid = sqlx::query(
            "SELECT coalesce(published_version_id, file_id) AS version_id FROM mcp.blob_uploads WHERE id = $1",
        )
        .bind(session.id.as_uuid())
        .fetch_one(self.pools.system())
        .await
        .map_err(from_sqlx)?
        .entity_uuid("version_id")?;
        let (place, at) = (session.place.clone(), session.updated_at);
        let (Some(checksum), Some(mime_type)) = (
            session.upload.computed_sha256.clone(),
            session.resolved_mime_type.clone(),
        ) else {
            return Err(ServiceError::Internal(anyhow::anyhow!(
                "published session without checksum or type"
            )));
        };
        // Not the title of the file, which somebody can have changed since.
        let filename = place.file_name(&session.filename, &mime_type)?;
        let size_bytes = session.upload.total_size_bytes;
        let keys = self.pools.keys().clone();
        self.pools
            .with_read_tx(&caller.caller, move |tx| {
                Box::pin(async move {
                    let upload = PublishedUpload {
                        place: &place,
                        filename,
                        mime_type,
                        size_bytes,
                        checksum,
                        at,
                    };
                    uploaded_file(tx, version, upload, &keys).await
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
    ) -> Result<(), UploadError> {
        // The place does not matter here. It can be gone, and the upload still counts as open.
        self.load_session_access(caller, upload_id).await?;

        let cleanup_target: Option<(StoreName, String, Option<String>, bool)> = {
            let mut tx = self.pools.begin_system_tx().await.map_err(from_sqlx)?;
            let row = sqlx::query(
                "SELECT
                   user_id,
                   capability_token_hash,
                   status,
                   store_name,
                   s3_key,
                   s3_upload_id,
                   (next_part_number > total_parts) AS may_have_assembled,
                   (expires_at <= now()) AS is_expired
                 FROM mcp.blob_uploads
                 WHERE id = $1
                 FOR UPDATE",
            )
            .bind(upload_id.as_uuid())
            .fetch_optional(&mut *tx)
            .await
            .map_err(from_sqlx)?;
            let Some(row) = row else {
                return Err(ServiceError::NotFound("Upload session not found.".to_string()).into());
            };
            let row_user_id: UserId = row.entity_uuid("user_id")?;
            if row_user_id != caller.caller.user_id() {
                return Err(ServiceError::NotFound("Upload session not found.".to_string()).into());
            }
            if let Some(caller_hash) = caller.capability_token_hash {
                let stored: Option<TokenHash> = row
                    .try_get::<Option<[u8; 32]>, _>("capability_token_hash")?
                    .map(TokenHash::from);
                if stored != Some(caller_hash) {
                    return Err(
                        ServiceError::NotFound("Upload session not found.".to_string()).into(),
                    );
                }
                let is_expired: bool = row.get("is_expired");
                if is_expired {
                    return Err(
                        ServiceError::Ended("Upload session has expired.".to_string()).into(),
                    );
                }
            }

            let status: MultipartUploadStatus = row.validated("status")?;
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
                    .map_err(from_sqlx)?;
                    tx.commit().await.map_err(from_sqlx)?;
                    Some((
                        row.validated("store_name")?,
                        row.get("s3_key"),
                        row.get("s3_upload_id"),
                        row.get("may_have_assembled"),
                    ))
                }
                MultipartUploadStatus::Completing => {
                    return Err(UploadError::coded(
                        UploadErrorCode::CompletionInProgress,
                        "Upload completion is currently in progress and cannot be aborted.",
                    ));
                }
                MultipartUploadStatus::ObjectCommitted | MultipartUploadStatus::Published => {
                    return Err(UploadError::coded(
                        UploadErrorCode::AlreadyCommitted,
                        "Upload has already been committed and cannot be aborted.",
                    ));
                }
                MultipartUploadStatus::AbortRequested | MultipartUploadStatus::Aborted => None,
            }
        };

        // Best-effort immediate S3 AbortMultipartUpload; on failure, `abort_requested` stays
        // durable for the background sweeper to finish cleanup. So it does with all parts uploaded: S3 may
        // have joined them before it answered with an error, and only the sweeper deletes the object.
        if let Some((store_name, s3_key, s3_upload_id, may_have_assembled)) = cleanup_target {
            let s3_cleaned = match s3_upload_id {
                None => true,
                Some(ref uid) => {
                    if let Some(ref registry) = self.registry
                        && let Some(s3_store) = registry.s3_store(&store_name)
                    {
                        s3_store.gc_store().abort_upload(&s3_key, uid).await.is_ok()
                    } else {
                        false
                    }
                }
            };
            if s3_cleaned
                && !may_have_assembled
                && let Err(err) = sqlx::query(
                    "UPDATE mcp.blob_uploads
                     SET status = 'aborted',
                         encrypted_dek = NULL,
                         updated_at = now()
                     WHERE id = $1 AND status = 'abort_requested'",
                )
                .bind(upload_id.as_uuid())
                .execute(self.pools.system())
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
) -> Result<SessionAccessRow, ServiceError> {
    service.load_session_access(caller, upload_id).await
}

pub async fn verify_live_write_authz(
    service: &FileTransfers,
    caller: &MultipartCaller,
    place: &UploadPlace,
) -> Result<(), ServiceError> {
    service.verify_live_write_authz(caller, place).await
}
