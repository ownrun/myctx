//! Uploads in parts, as the database keeps them between the requests of one upload.

pub mod complete;
pub mod part;
pub mod start;

use anyhow::Context as _;
use jiff::Timestamp;
use myctx_caller::ServiceError;
use myctx_types::{
    AgentId, GenerationId, MultipartUploadStatus, SavedUpload, Sha256Hex, StoreName, TokenHash,
    UploadUuid, UserId, VersionUuid,
};
use sqlx::postgres::PgRow;
use sqlx::types::Json;
use sqlx::{PgExecutor, Row};

use crate::db::DbPools;
use crate::records::files::place::UploadPlace;
use crate::records::texts::StoredText;
use crate::tx::SystemTx;
use crate::{RowEntityUuid, RowTimestamp, RowValidated, from_sqlx};

/// An upload in parts.
pub struct UploadSession {
    pub id: UploadUuid,
    /// The ID that a new version gets.
    pub file_id: VersionUuid,
    /// The version with these contents. It is another one if the file had them before.
    pub version_id: VersionUuid,
    pub user_id: UserId,
    pub actor: String,
    pub place: UploadPlace,
    pub capability_token_hash: Option<TokenHash>,
    pub store_name: StoreName,
    /// What the store needs to go on with the upload.
    pub upload: SavedUpload,
    pub s3_etag: Option<String>,
    pub filename: String,
    pub description: StoredText,
    pub declared_mime_type: Option<String>,
    pub resolved_mime_type: Option<String>,
    pub reason: String,
    pub next_part_number: u32,
    pub in_flight_part: Option<i32>,
    pub expected_sha256: Option<Sha256Hex>,
    pub status: MultipartUploadStatus,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    pub expires_at: Timestamp,
    pub is_expired: bool,
    pub lease_active: bool,
    pub is_stale_15m: bool,
}

impl UploadSession {
    pub fn uploaded_bytes(&self) -> u64 {
        let total_size = self.upload.total_size_bytes;
        if self.next_part_number > self.upload.total_parts {
            total_size
        } else {
            u64::from(self.next_part_number.saturating_sub(1))
                .saturating_mul(self.upload.part_size_bytes)
                .min(total_size)
        }
    }
}

macro_rules! session_select_sql {
    ($suffix:literal) => {
        concat!(
            "SELECT
               id,
               file_id,
               coalesce(published_version_id, file_id) AS version_id,
               user_id,
               actor,
               document_id,
               replace_file_id,
               space,
               prefix,
               details,
               sensitive,
               capability_token_hash,
               store_name,
               store_id,
               blob_id,
               s3_key,
               s3_upload_id,
               s3_etag,
               chunks_per_part,
               gen_id,
               gen_commitment,
               encrypted_dek,
               filename,
               description,
               sealed_description AS sealed,
               declared_mime_type,
               resolved_mime_type,
               reason,
               total_size_bytes,
               part_size_bytes,
               total_parts,
               next_part_number,
               in_flight_part,
               sha256_checkpoint,
               computed_sha256,
               expected_sha256,
               status,
               created_at,
               updated_at,
               expires_at,
               (expires_at <= now()) AS is_expired,
               (in_flight_until IS NOT NULL AND in_flight_until > now()) AS lease_active,
               (updated_at < now() - interval '15 minutes') AS is_stale_15m
             FROM mcp.blob_uploads ",
            $suffix
        )
    };
}

impl UploadSession {
    fn from_row(row: &PgRow) -> Result<Self, ServiceError> {
        // The table refuses numbers below 0.
        let int = |column| u32::try_from(row.get::<i32, _>(column)).context(column);
        let bigint = |column| u64::try_from(row.get::<i64, _>(column)).context(column);
        Ok(Self {
            id: row.entity_uuid("id")?,
            file_id: row.entity_uuid("file_id")?,
            version_id: row.entity_uuid("version_id")?,
            user_id: row.entity_uuid("user_id")?,
            actor: row.get("actor"),
            place: place(row)?,
            capability_token_hash: link_hash(row)?,
            store_name: row.validated("store_name")?,
            upload: SavedUpload {
                store_id: row.entity_uuid("store_id")?,
                blob_id: row.entity_uuid("blob_id")?,
                s3_key: row.get("s3_key"),
                s3_upload_id: row.get("s3_upload_id"),
                chunks_per_part: int("chunks_per_part")?,
                gen_id: GenerationId::try_from(
                    u32::try_from(row.get::<i64, _>("gen_id")).context("gen_id")?,
                )
                .context("gen_id")?,
                gen_commitment: row.validated("gen_commitment")?,
                encrypted_dek: row.get("encrypted_dek"),
                total_size_bytes: bigint("total_size_bytes")?,
                part_size_bytes: bigint("part_size_bytes")?,
                total_parts: int("total_parts")?,
                sha256_checkpoint: row.get("sha256_checkpoint"),
                computed_sha256: row.opt_validated("computed_sha256")?,
            },
            s3_etag: row.get("s3_etag"),
            filename: row.get("filename"),
            description: StoredText::from_row(row, "description")?,
            declared_mime_type: row.get("declared_mime_type"),
            resolved_mime_type: row.get("resolved_mime_type"),
            reason: row.get("reason"),
            next_part_number: int("next_part_number")?,
            in_flight_part: row.get("in_flight_part"),
            expected_sha256: row.opt_validated("expected_sha256")?,
            status: row.validated("status")?,
            created_at: row.timestamp("created_at"),
            updated_at: row.timestamp("updated_at"),
            expires_at: row.timestamp("expires_at"),
            is_expired: row.get("is_expired"),
            lease_active: row.get("lease_active"),
            is_stale_15m: row.get("is_stale_15m"),
        })
    }
}

fn place(row: &PgRow) -> Result<UploadPlace, ServiceError> {
    Ok(match row.opt_entity_uuid("replace_file_id")? {
        Some(version) => UploadPlace::Replace { version },
        None => UploadPlace::New {
            space: row.opt_validated("space")?,
            prefix: row.validated("prefix")?,
            sensitive: row.get("sensitive"),
            attach_to: row.opt_entity_uuid("document_id")?,
            details: row.try_get::<Json<_>, _>("details").map_err(from_sqlx)?.0,
        },
    })
}

fn link_hash(row: &PgRow) -> Result<Option<TokenHash>, ServiceError> {
    Ok(row
        .try_get::<Option<[u8; 32]>, _>("capability_token_hash")
        .map_err(from_sqlx)?
        .map(TokenHash::from))
}

pub async fn find_session(
    pools: &DbPools,
    id: UploadUuid,
) -> Result<Option<UploadSession>, ServiceError> {
    sqlx::query(session_select_sql!("WHERE id = $1"))
        .bind(id.as_uuid())
        .fetch_optional(pools.system())
        .await
        .map_err(from_sqlx)?
        .as_ref()
        .map(UploadSession::from_row)
        .transpose()
}

/// [`find_session`], and nobody else changes it until the transaction ends.
async fn lock_session(
    tx: &mut SystemTx,
    id: UploadUuid,
) -> Result<Option<UploadSession>, ServiceError> {
    sqlx::query(session_select_sql!("WHERE id = $1 FOR UPDATE"))
        .bind(id.as_uuid())
        .fetch_optional(&mut **tx)
        .await
        .map_err(from_sqlx)?
        .as_ref()
        .map(UploadSession::from_row)
        .transpose()
}

/// Uploads that have been `completing` for 15 minutes, the oldest first.
pub async fn find_stale_completing(
    pools: &DbPools,
    limit: i64,
) -> Result<Vec<Result<UploadSession, ServiceError>>, ServiceError> {
    read_sessions(
        sqlx::query(session_select_sql!(
            "WHERE status = 'completing'
               AND updated_at < now() - interval '15 minutes'
             ORDER BY updated_at ASC
             LIMIT $1"
        ))
        .bind(limit)
        .fetch_all(pools.system())
        .await,
    )
}

/// Uploads whose object is stored but not published, after 15 minutes or once they have expired.
pub async fn find_stale_committed(
    pools: &DbPools,
    limit: i64,
) -> Result<Vec<Result<UploadSession, ServiceError>>, ServiceError> {
    read_sessions(
        sqlx::query(session_select_sql!(
            "WHERE status = 'object_committed'
               AND (expires_at < now() OR updated_at < now() - interval '15 minutes')
             ORDER BY updated_at ASC
             LIMIT $1"
        ))
        .bind(limit)
        .fetch_all(pools.system())
        .await,
    )
}

/// Uploads that the store still has to cancel.
pub async fn find_abort_requested(
    pools: &DbPools,
    limit: i64,
) -> Result<Vec<Result<UploadSession, ServiceError>>, ServiceError> {
    read_sessions(
        sqlx::query(session_select_sql!(
            "WHERE status = 'abort_requested'
             ORDER BY updated_at ASC
             LIMIT $1"
        ))
        .bind(limit)
        .fetch_all(pools.system())
        .await,
    )
}

/// Each row has a result of its own, so that one that cannot be read does not stop those before it.
fn read_sessions(
    rows: sqlx::Result<Vec<PgRow>>,
) -> Result<Vec<Result<UploadSession, ServiceError>>, ServiceError> {
    Ok(rows
        .map_err(from_sqlx)?
        .iter()
        .map(UploadSession::from_row)
        .collect())
}

/// Whose upload it is and where it goes, to check who asks.
pub struct SessionAccess {
    pub user_id: UserId,
    pub place: UploadPlace,
    pub capability_token_hash: Option<TokenHash>,
    pub status: MultipartUploadStatus,
    pub is_expired: bool,
    /// Its version exists, also if the server stopped before it noted that in `status`.
    pub is_published: bool,
}

pub async fn find_session_access(
    pools: &DbPools,
    id: UploadUuid,
) -> Result<Option<SessionAccess>, ServiceError> {
    sqlx::query(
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
    .bind(id.as_uuid())
    .fetch_optional(pools.system())
    .await
    .map_err(from_sqlx)?
    .map(|row| {
        Ok(SessionAccess {
            user_id: row.entity_uuid("user_id")?,
            place: place(&row)?,
            capability_token_hash: link_hash(&row)?,
            status: row.validated("status")?,
            is_expired: row.get("is_expired"),
            is_published: row.get("is_published"),
        })
    })
    .transpose()
}

/// Who started an upload, for a request that has only its link.
pub struct SessionStarter {
    pub user_id: UserId,
    pub actor: String,
    pub agent_id: Option<AgentId>,
    /// Whether the file goes to a document.
    pub attaches: bool,
    pub capability_token_hash: Option<TokenHash>,
    pub created_at: Timestamp,
    pub is_expired: bool,
}

pub async fn find_session_starter(
    pools: &DbPools,
    id: UploadUuid,
) -> Result<Option<SessionStarter>, ServiceError> {
    sqlx::query(
        "SELECT
           user_id,
           actor, agent_id, document_id IS NOT NULL AS attaches,
           capability_token_hash,
           created_at,
           (expires_at <= now()) AS is_expired
         FROM mcp.blob_uploads
         WHERE id = $1",
    )
    .bind(id.as_uuid())
    .fetch_optional(pools.system())
    .await
    .map_err(from_sqlx)?
    .map(|row| {
        Ok(SessionStarter {
            user_id: row.entity_uuid("user_id")?,
            actor: row.get("actor"),
            agent_id: row.opt_validated("agent_id")?,
            attaches: row.get("attaches"),
            capability_token_hash: link_hash(&row)?,
            created_at: row.timestamp("created_at"),
            is_expired: row.get("is_expired"),
        })
    })
    .transpose()
}

/// The upload that a link started last.
pub struct SessionOfLink {
    pub id: UploadUuid,
    /// From [`LinkClaim::declaration`](start::LinkClaim::declaration).
    pub declaration: Option<Vec<u8>>,
    pub chunks_per_part: u32,
}

/// `None` also once that upload is `aborted`.
pub async fn find_session_of_link(
    pools: &DbPools,
    link: TokenHash,
) -> Result<Option<SessionOfLink>, ServiceError> {
    sqlx::query(
        "SELECT id,declaration_digest,chunks_per_part FROM mcp.blob_uploads
         WHERE capability_token_hash=$1 AND status<>'aborted'
         ORDER BY created_at DESC LIMIT 1",
    )
    .bind(link.to_bytes())
    .fetch_optional(pools.system())
    .await
    .map_err(from_sqlx)?
    .map(|row| {
        Ok(SessionOfLink {
            id: row.entity_uuid("id")?,
            declaration: row.get("declaration_digest"),
            chunks_per_part: u32::try_from(row.get::<i32, _>("chunks_per_part"))
                .context("chunks_per_part")?,
        })
    })
    .transpose()
}

/// A part that the store has.
pub struct SavedPart {
    pub part_number: u32,
    pub etag: String,
}

/// The parts of an upload in their order.
pub async fn load_parts<'e>(
    executor: impl PgExecutor<'e>,
    id: UploadUuid,
) -> Result<Vec<SavedPart>, ServiceError> {
    sqlx::query(
        "SELECT part_number, etag
         FROM mcp.blob_upload_parts
         WHERE upload_id = $1
         ORDER BY part_number ASC",
    )
    .bind(id.as_uuid())
    .fetch_all(executor)
    .await
    .map_err(from_sqlx)?
    .iter()
    .map(|row| {
        Ok(SavedPart {
            part_number: u32::try_from(row.get::<i32, _>("part_number")).context("part_number")?,
            etag: row.get("etag"),
        })
    })
    .collect()
}
