use std::sync::Arc;

use jiff::Timestamp;
use myctx_blobs::BlobStore;
use myctx_config::FilesConfig;
use myctx_core::db::{DbPools, TxContext, add_blob};
use myctx_core::error::{AppError, ErrorCode};
use myctx_core::tx::UserTx;
use myctx_core::types::AuthUser;
use myctx_core::{Keys, RowEntityUuid, RowTimestamp, RowValidated};
use myctx_store::files::{CannotSee, cannot_see, cannot_see_new};
use myctx_types::{
    AuditReason, BlobPutResult, DocumentBody, RecordKind, RecordLevel, RecordPrefix, RecordUuid,
    SealedValue, Sha256Hex, ShortDescription, SpaceName, UploadFilename, Username, VersionUuid,
};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use uuid::Uuid;

use crate::error::{UploadError, UploadErrorCode};
use crate::multipart::acquire_upload_advisory_lock;
use crate::security::{extract_and_validate_filename, format_bytes, resolve_upload_mime};

/// Where an upload goes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum UploadPlace {
    /// A new file, on a document if there is one. Without a space it goes to the personal space, whose name can
    /// change before the upload ends.
    New {
        space: Option<SpaceName>,
        prefix: RecordPrefix,
        sensitive: bool,
        attach_to: Option<RecordUuid>,
    },
    /// New contents for the file that has this version now. They are refused if the file got others meanwhile.
    Replace { version: VersionUuid },
}

/// What a caller says about the place of an upload.
#[derive(Debug, Clone, Default)]
pub struct PlaceRequest {
    pub space: Option<SpaceName>,
    pub prefix: Option<RecordPrefix>,
    pub sensitive: bool,
    pub attach_to: Option<RecordUuid>,
    pub replace_file_id: Option<RecordUuid>,
    pub expected_revision: Option<i32>,
}

impl PlaceRequest {
    /// Check that the caller may upload there, before any bytes are read. A new file goes to the personal space if
    /// no other was given, also when it is attached to a shared document, because attaching shares nothing. It gets
    /// the prefix of its document if both are in the same space.
    pub async fn resolve(self, pools: &DbPools, ctx: &TxContext) -> Result<UploadPlace, AppError> {
        self.resolve_in_tx(&mut pools.begin_user_tx(ctx).await?)
            .await
    }

    /// The place for an upload link, and who of its document will not see the file. Without a space, the file goes to
    /// `own_space`.
    pub async fn resolve_for_link(
        self,
        pools: &DbPools,
        ctx: &TxContext,
        own_space: &str,
    ) -> Result<(UploadPlace, CannotSee), AppError> {
        let tx = &mut pools.begin_user_tx(ctx).await?;
        let place = self.resolve_in_tx(tx).await?;
        let cannot_see = match &place {
            UploadPlace::New {
                attach_to: Some(document),
                space,
                sensitive: false,
                ..
            } => {
                let space = space.as_ref().map_or(own_space, SpaceName::as_str);
                cannot_see_new(tx, *document, space).await?
            }
            _ => CannotSee::default(),
        };
        Ok((place, cannot_see))
    }

    pub async fn resolve_in_tx(self, tx: &mut UserTx) -> Result<UploadPlace, AppError> {
        let new_file = self
            .replace_file_id
            .is_none()
            .then_some((self.space.as_ref(), self.attach_to.is_some()));
        let caller = require_uploader(tx, new_file).await?;
        if let Some(file) = self.replace_file_id {
            if self.attach_to.is_some() || self.space.is_some() || self.prefix.is_some() {
                return Err(AppError::BadRequest(
                    "A new version stays where the file is. Leave out the document, space and prefix."
                        .into(),
                ));
            }
            require_edit(tx, file, RecordKind::File).await?;
            let current = current_file(tx, file.into_uuid()).await?;
            if self
                .expected_revision
                .is_some_and(|expected| expected != current.revision)
            {
                return Err(file_replaced());
            }
            return Ok(UploadPlace::Replace {
                version: current.version,
            });
        }
        let document = match self.attach_to {
            Some(id) => Some(require_edit(tx, id, RecordKind::Document).await?),
            None => None,
        };
        let space = self
            .space
            .filter(|space| space.as_str() != caller.personal_space);
        let place = space
            .as_ref()
            .map_or(caller.personal_space.as_str(), SpaceName::as_str);
        let beside = document
            .as_ref()
            .filter(|document| document.space.as_str() == place)
            .map(|document| document.prefix.clone());
        Ok(UploadPlace::New {
            prefix: self.prefix.or(beside).unwrap_or_default(),
            // Nobody asks an assistant whether a file is sensitive, so it is if its document is.
            sensitive: self.sensitive
                || caller.is_assistant && document.is_some_and(|d| d.sensitive),
            attach_to: self.attach_to,
            space,
        })
    }
}

impl UploadPlace {
    /// A description as the database keeps it until the file exists: readable, or encrypted for a sensitive file. A new
    /// version has none, because it keeps the one of the file. `file` stands for the file.
    pub(crate) fn store_description(
        &self,
        description: ShortDescription,
        file: VersionUuid,
        keys: &Keys,
    ) -> Result<(ShortDescription, Option<SealedValue>), AppError> {
        match self {
            Self::New {
                sensitive: true, ..
            } => Ok((
                ShortDescription::default(),
                Some(keys.seal_upload(file, description.as_str())?),
            )),
            Self::New { .. } => Ok((description, None)),
            Self::Replace { .. } => Ok((ShortDescription::default(), None)),
        }
    }

    pub fn attach_to(&self) -> Option<RecordUuid> {
        match self {
            Self::New { attach_to, .. } => *attach_to,
            Self::Replace { .. } => None,
        }
    }

    pub fn replaced_version(&self) -> Option<VersionUuid> {
        match self {
            Self::New { .. } => None,
            Self::Replace { version } => Some(*version),
        }
    }

    /// Who can open the file afterwards, for the person who is about to choose one.
    pub async fn readers(
        &self,
        pools: &DbPools,
        ctx: &TxContext,
    ) -> Result<UploadReaders, AppError> {
        let (space, sensitive) = match self {
            Self::New {
                space, sensitive, ..
            } => (space.clone(), *sensitive),
            Self::Replace { .. } => (None, false),
        };
        let version = self.replaced_version();
        pools
            .with_user_tx(ctx, move |tx| {
                Box::pin(async move {
                    let row = sqlx::query(
                        "SELECT * FROM context.upload_readers(coalesce($1, context.acting_user()), $2)",
                    )
                    .bind(space.as_ref().map(SpaceName::as_str))
                    .bind(version.map(VersionUuid::into_uuid))
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?
                    .ok_or_else(unavailable)?;
                    Ok(UploadReaders {
                        space: row.validated("space")?,
                        sensitive: sensitive || row.get("sensitive"),
                        people: row.validated_vec("people")?,
                        others: row.get("others"),
                    })
                })
            })
            .await
    }

    /// Check again that the caller may still upload there. Publishing it checks too, but then all bytes are stored.
    pub async fn preflight(&self, pools: &DbPools, ctx: &TxContext) -> Result<(), AppError> {
        let place = self.clone();
        pools
            .with_user_tx(ctx, move |tx| {
                Box::pin(async move {
                    let new_file = match &place {
                        Self::New {
                            space, attach_to, ..
                        } => Some((space.as_ref(), attach_to.is_some())),
                        Self::Replace { .. } => None,
                    };
                    require_uploader(tx, new_file).await?;
                    match place {
                        Self::New {
                            attach_to: Some(document),
                            ..
                        } => require_edit(tx, document, RecordKind::Document)
                            .await
                            .map(drop),
                        Self::New { .. } => Ok(()),
                        Self::Replace { version } => file_to_replace(tx, version).await.map(drop),
                    }
                })
            })
            .await
    }
}

/// Where an upload goes and who can open it there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadReaders {
    pub space: SpaceName,
    pub sensitive: bool,
    pub people: Vec<Username>,
    /// People from circles that the uploader is not in.
    pub others: i64,
}

fn unavailable() -> AppError {
    AppError::NotFound("The document or file is not available.".into())
}

fn file_replaced() -> AppError {
    AppError::tool(
        ErrorCode::VersionConflict,
        "Someone else changed the file first. Load it again.",
    )
}

#[derive(sqlx::FromRow)]
struct Uploader {
    may_upload: bool,
    personal_space: String,
    is_assistant: bool,
}

/// Checked before any bytes are stored. `new_file` is the space of a new file and whether it goes to a document.
async fn require_uploader(
    tx: &mut UserTx,
    new_file: Option<(Option<&SpaceName>, bool)>,
) -> Result<Uploader, AppError> {
    let (space, attached) = new_file.unwrap_or_default();
    let caller: Uploader = sqlx::query_as(
        "SELECT s.may_upload, coalesce(context.acting_user(), '') AS personal_space, context.is_assistant() AS is_assistant,
                CASE WHEN s.may_upload AND $3
                  THEN context.check_may_add('file', coalesce($1, context.acting_user()), $2) END
         FROM (SELECT context.has_scope('vault:write') AS may_upload) s",
    )
    .bind(space.map(SpaceName::as_str))
    .bind(attached)
    .bind(new_file.is_some())
    .fetch_one(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;
    if !caller.may_upload {
        return Err(AppError::tool(
            ErrorCode::VaultAccessDenied,
            "This sign-in does not allow adding or changing files.",
        ));
    }
    Ok(caller)
}

struct CurrentFile {
    id: RecordUuid,
    version: VersionUuid,
    revision: i32,
}

/// The file that still has this version, if the caller may replace it.
async fn file_to_replace(tx: &mut UserTx, version: VersionUuid) -> Result<CurrentFile, AppError> {
    let file = current_file(tx, version.into_uuid()).await?;
    require_edit(tx, file.id, RecordKind::File).await?;
    if file.version != version {
        return Err(file_replaced());
    }
    Ok(file)
}

/// The file with this ID, or with this ID of a version.
async fn current_file(tx: &mut UserTx, id: Uuid) -> Result<CurrentFile, AppError> {
    let row =
        sqlx::query("SELECT record_id, version_id, revision FROM context.file_to_replace($1)")
            .bind(id)
            .fetch_optional(&mut **tx)
            .await
            .map_err(AppError::from_sqlx)?
            .ok_or_else(unavailable)?;
    Ok(CurrentFile {
        id: row.entity_uuid("record_id")?,
        version: row.entity_uuid("version_id")?,
        revision: row.get("revision"),
    })
}

struct EditTarget {
    space: SpaceName,
    prefix: RecordPrefix,
    sensitive: bool,
}

/// Explain early why the caller cannot change a document or file. The change itself checks again.
async fn require_edit(
    tx: &mut UserTx,
    id: RecordUuid,
    kind: RecordKind,
) -> Result<EditTarget, AppError> {
    let row = sqlx::query(
        "SELECT r.space, r.prefix, r.sensitive, r.archived_at IS NOT NULL AS archived,
                context.my_record_access(r.id) >= 2 AS can_write, context.may_edit(r.id) AS may_edit
         FROM context.records r WHERE r.id = $1 AND r.kind = $2",
    )
    .bind(id.as_uuid())
    .bind(kind.as_str())
    .fetch_optional(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?
    .ok_or_else(unavailable)?;
    if !row.get::<bool, _>("can_write") {
        return Err(AppError::tool(
            ErrorCode::WriteAccessDenied,
            "You only have read access and cannot change it.",
        ));
    }
    if row.get("archived") {
        return Err(AppError::tool(
            ErrorCode::DocumentArchived,
            "It is archived and cannot be changed.",
        ));
    }
    if !row.get::<bool, _>("may_edit") {
        return Err(AppError::approval_required(&[id], RecordLevel::Edit));
    }
    Ok(EditTarget {
        space: row.validated("space")?,
        prefix: row.validated("prefix")?,
        sensitive: row.get("sensitive"),
    })
}

/// A file for the MCP `upload_file` tool, with its contents in memory.
#[derive(Debug, Clone)]
pub struct DirectUploadRequest {
    pub place: PlaceRequest,
    pub filename: String,
    pub bytes: Vec<u8>,
    pub mime_type: Option<String>,
    pub is_text: bool,
    /// Replacing a file keeps its description.
    pub description: String,
    pub reason: String,
}

/// A file after an upload.
#[derive(Debug, Clone)]
pub struct UploadedFileResult {
    pub file_id: RecordUuid,
    pub version_id: VersionUuid,
    /// Missing if an assistant replaced a file that it may not read.
    pub version: Option<i32>,
    pub revision: i32,
    /// The document that the upload attached it to.
    pub document_id: Option<RecordUuid>,
    pub space: SpaceName,
    pub prefix: RecordPrefix,
    pub sensitive: bool,
    pub filename: String,
    pub description: String,
    pub mime_type: String,
    pub size_bytes: u64,
    pub checksum: Sha256Hex,
    pub created_by: String,
    pub created_at: Timestamp,
    /// Who sees the document but not the file.
    pub cannot_see: CannotSee,
}

/// Uploaded contents that are stored but not yet a file.
pub struct CommitUploadParams {
    pub place: UploadPlace,
    pub filename: String,
    /// Not used for a new version, which keeps the description of the file.
    pub description: String,
    pub mime_type: String,
}

/// Save stored contents as a file, in one transaction with the access checks.
///
/// An upload in parts has reserved the ID of the version (`reserved`). Its lock keeps the sweeper from deleting the
/// contents while they are published.
pub async fn commit_direct_upload(
    pools: &DbPools,
    write_ctx: &TxContext,
    params: CommitUploadParams,
    staged: BlobPutResult,
) -> Result<UploadedFileResult, AppError> {
    commit_upload(pools, write_ctx, params, staged, UploadOrigin::Direct).await
}

pub async fn commit_multipart_upload(
    pools: &DbPools,
    write_ctx: &TxContext,
    params: CommitUploadParams,
    staged: BlobPutResult,
    version: VersionUuid,
) -> Result<UploadedFileResult, UploadError> {
    let keys = pools.keys().clone();
    let published = pools
        .with_user_tx_err(write_ctx, move |tx| {
            Box::pin(
                async move { publish_multipart_upload(tx, params, staged, version, &keys).await },
            )
        })
        .await?;
    pools.wake_file_indexing();
    Ok(published)
}

pub(crate) enum UploadOrigin {
    Direct,
    Link { attempt: Uuid, target: Option<Uuid> },
}

pub(crate) async fn commit_upload(
    pools: &DbPools,
    write_ctx: &TxContext,
    params: CommitUploadParams,
    staged: BlobPutResult,
    origin: UploadOrigin,
) -> Result<UploadedFileResult, AppError> {
    let keys = pools.keys().clone();
    let published = pools
        .with_user_tx(write_ctx, move |tx| {
            Box::pin(async move { publish_upload(tx, params, staged, origin, &keys).await })
        })
        .await?;
    pools.wake_file_indexing();
    Ok(published)
}

async fn publish_multipart_upload(
    tx: &mut UserTx,
    params: CommitUploadParams,
    staged: BlobPutResult,
    version: VersionUuid,
    keys: &Keys,
) -> Result<UploadedFileResult, UploadError> {
    acquire_upload_advisory_lock(tx, version).await?;
    let publishable: bool = sqlx::query_scalar("SELECT context.assert_upload_publishable($1, $2)")
        .bind(version.as_uuid())
        .bind(staged.blob_ref.to_uri())
        .fetch_one(&mut **tx)
        .await?;
    if !publishable {
        return Err(UploadError::coded(
            UploadErrorCode::UploadAborted,
            "Upload session is no longer publishable.",
        ));
    }
    publish_version(tx, params, staged, version, keys)
        .await
        .map_err(UploadError::App)
}

async fn publish_upload(
    tx: &mut UserTx,
    params: CommitUploadParams,
    staged: BlobPutResult,
    origin: UploadOrigin,
    keys: &Keys,
) -> Result<UploadedFileResult, AppError> {
    let version = match origin {
        UploadOrigin::Direct => VersionUuid::now_v7(),
        UploadOrigin::Link { attempt, target } => {
            crate::capability::spend(tx, target, attempt).await?;
            VersionUuid::now_v7()
        }
    };
    publish_version(tx, params, staged, version, keys).await
}

async fn publish_version(
    tx: &mut UserTx,
    params: CommitUploadParams,
    staged: BlobPutResult,
    version: VersionUuid,
    keys: &Keys,
) -> Result<UploadedFileResult, AppError> {
    let CommitUploadParams {
        place,
        filename,
        description,
        mime_type,
    } = params;
    add_blob(tx, &staged).await?;
    let document_id = place.attach_to();
    match place {
        UploadPlace::New {
            space,
            prefix,
            sensitive,
            attach_to,
        } => {
            // The encrypted text belongs to its record, so choose the ID here.
            let id = RecordUuid::now_v7();
            let (body, sealed) = keys.stored_text(id, sensitive, &description)?;
            sqlx::query(
                "SELECT context.add_record('file', coalesce($1, context.acting_user()), $2, $3, p_prefix => $4,
                   p_sensitive => $5, p_mime => $6, p_checksum => $7, p_version => $8, p_attach_to => $9,
                   p_id => $10, p_sealed => $11)",
            )
            .bind(space.as_ref().map(SpaceName::as_str))
            .bind(filename)
            .bind(body)
            .bind(prefix.as_str())
            .bind(sensitive)
            .bind(&mime_type)
            .bind(staged.sha256_hex.as_str())
            .bind(version.as_uuid())
            .bind(attach_to.map(RecordUuid::into_uuid))
            .bind(id.as_uuid())
            .bind(sealed.as_ref().map(SealedValue::as_bytes))
            .execute(&mut **tx)
            .await
            .map_err(AppError::from_sqlx)?;
        }
        UploadPlace::Replace { version: replaced } => {
            let current = file_to_replace(tx, replaced).await?;
            let name: String =
                sqlx::query_scalar("SELECT title FROM context.records WHERE id = $1")
                    .bind(current.id.as_uuid())
                    .fetch_one(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;
            let name = UploadFilename::for_contents(&name, &mime_type)?;
            sqlx::query(
                "SELECT context.replace_file($1, $2, $3, $4, p_title => $5, p_version => $6)",
            )
            .bind(current.id.as_uuid())
            .bind(current.revision)
            .bind(&mime_type)
            .bind(staged.sha256_hex.as_str())
            .bind(name.as_str())
            .bind(version.as_uuid())
            .execute(&mut **tx)
            .await
            .map_err(AppError::from_sqlx)?;
        }
    }
    uploaded_file(
        tx,
        version,
        document_id,
        mime_type,
        staged.size_bytes,
        staged.sha256_hex,
        keys,
    )
    .await
}

/// The file of an upload that has published this version. An assistant with an approval, or one that adds a
/// sensitive file, may not read all of it.
pub(crate) async fn uploaded_file(
    tx: &mut UserTx,
    version: VersionUuid,
    document_id: Option<RecordUuid>,
    mime_type: String,
    size_bytes: u64,
    checksum: Sha256Hex,
    keys: &Keys,
) -> Result<UploadedFileResult, AppError> {
    let file = current_file(tx, version.into_uuid()).await?;
    let row = sqlx::query(
        "SELECT r.space, r.prefix, r.sensitive, r.title, r.revision, v.version, t.body, t.sealed,
                coalesce(v.created_at, r.updated_at) AS saved_at,
                context.person_name(coalesce(v.created_by, r.updated_by)) AS saved_by
         FROM context.records r LEFT JOIN context.record_versions v ON v.id = $2
         LEFT JOIN context.record_texts t ON t.record_id = r.id
         WHERE r.id = $1",
    )
    .bind(file.id.as_uuid())
    .bind(version.as_uuid())
    .fetch_one(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;
    let cannot_see = match document_id {
        Some(document) => cannot_see(tx, document, file.id).await?,
        None => CannotSee::default(),
    };
    Ok(UploadedFileResult {
        file_id: file.id,
        version_id: version,
        version: row.get("version"),
        revision: row.get("revision"),
        document_id,
        space: row.validated("space")?,
        prefix: row.validated("prefix")?,
        sensitive: row.get("sensitive"),
        filename: row.get("title"),
        description: keys.text(file.id, &row)?.unwrap_or_default(),
        mime_type,
        size_bytes,
        checksum,
        created_by: row.get("saved_by"),
        created_at: row.timestamp("saved_at"),
        cannot_see,
    })
}

/// Store a direct (in-memory) file upload for the MCP `upload_file` tool.
pub async fn store_direct_upload(
    pools: &DbPools,
    blobs: &Arc<dyn BlobStore>,
    files_config: &FilesConfig,
    auth: &AuthUser,
    req: DirectUploadRequest,
) -> Result<UploadedFileResult, AppError> {
    let effective_max =
        (files_config.max_direct_upload_bytes as u64).min(files_config.max_blob_bytes);
    if req.bytes.is_empty() {
        return Err(AppError::BadRequest("Uploaded file is empty.".to_string()));
    }
    let size_bytes = req.bytes.len() as u64;
    if size_bytes > effective_max {
        return Err(AppError::PayloadTooLarge(format!(
            "File exceeds maximum allowed direct upload size of {}.",
            format_bytes(effective_max)
        )));
    }

    let filename = extract_and_validate_filename(&req.filename)?;
    let mime_type = resolve_upload_mime(req.mime_type.as_deref(), &req.bytes, req.is_text)?;
    let filename = UploadFilename::try_with_mime(filename.as_str(), &mime_type)?.into_inner();
    let description = DocumentBody::try_new(req.description)?.into_inner();
    let reason = AuditReason::parse_or_default(Some(&req.reason), "MCP file upload")?;

    // Pre-flight RLS & privilege check BEFORE writing to BlobStore (zero orphan blobs)
    let mut preflight_ctx = TxContext::read_only(
        auth.user_id,
        auth.scopes.clone(),
        auth.actor.clone(),
        pools.default_statement_timeout(),
    )
    .with_credential_id(auth.credential_id.clone());
    preflight_ctx.secret_client.clone_from(&auth.secret_client);
    let place = req.place.resolve(pools, &preflight_ctx).await?;

    pools.check_file_size(&preflight_ctx, size_bytes).await?;
    let staged = blobs
        .put(Box::pin(std::io::Cursor::new(req.bytes)), effective_max)
        .await?;

    let mut write_ctx = TxContext::read_write(
        auth.user_id,
        auth.scopes.clone(),
        auth.actor.clone(),
        Some(reason.into_inner()),
        pools.file_statement_timeout(),
    )
    .with_credential_id(auth.credential_id.clone());
    write_ctx.secret_client.clone_from(&auth.secret_client);
    let result = commit_direct_upload(
        pools,
        &write_ctx,
        CommitUploadParams {
            place,
            filename,
            description,
            mime_type,
        },
        staged,
    )
    .await?;

    tracing::info!(
        file_id = %result.file_id,
        document_id = ?result.document_id,
        db_role = %auth.db_role,
        mime_type = %result.mime_type,
        size_bytes = result.size_bytes,
        "uploaded file via direct mcp helper"
    );

    Ok(result)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use anyhow::Context as _;
    use myctx_blobs::LocalPlaintextBlobStore;
    use myctx_blobs::test_helpers::test_runtime_secrets;
    use myctx_config::{Config, DbRole};
    use myctx_types::{AuthScope, EffectiveScopes};
    use sqlx::postgres::PgPoolOptions;

    use super::*;

    type DummyUploadEnv = (
        DbPools,
        Arc<LocalPlaintextBlobStore>,
        FilesConfig,
        AuthUser,
        myctx_blobs::test_helpers::TestTempDir,
    );

    fn dummy_env() -> anyhow::Result<DummyUploadEnv> {
        let main_pool =
            PgPoolOptions::new().connect_lazy("postgres://myctx_mcp:pw@127.0.0.1:5432/context")?;
        let file_pool =
            PgPoolOptions::new().connect_lazy("postgres://myctx_mcp:pw@127.0.0.1:5432/context")?;
        let pools = DbPools::from_pools(
            main_pool,
            file_pool,
            std::time::Duration::from_secs(10),
            std::time::Duration::from_secs(30),
        );
        let root = myctx_blobs::test_helpers::TestTempDir::uncreated("upload-test");
        let blobs = Arc::new(LocalPlaintextBlobStore::open(root.path().to_path_buf())?);
        let toml = format!(
            r#"
[server]
bind_addr = "127.0.0.1:8090"
public_base_url = "https://ctx.example.com"

[auth.provider]
id = "rauthy"
display_name = "Rauthy"
issuer = "https://id.ts.example.com/auth/v1"
client_id = "myctx-console"

[auth.external_as]
provider = "rauthy"
scopes_supported = ["context:read", "context:write", "vault:read", "vault:write"]
required_scopes = ["context:read"]

[files]
blob_dir = "{}"
max_blob_bytes = 1048576
max_direct_upload_bytes = 1024
"#,
            root.path().display()
        );
        let secrets = test_runtime_secrets(HashMap::new());
        let files_config = Config::from_toml_and_secrets(&toml, secrets)?.files;
        let auth = AuthUser {
            user_id: myctx_types::UserId::from_non_nil(Uuid::now_v7())?,
            subject: myctx_types::OidcSubject::try_new("sub-alice")?,
            issuer: myctx_types::StoredOidcIssuer::try_new("https://id.ts.example.com/auth/v1")?,
            db_role: DbRole::parse("alice")?,
            client_id: "claude-myctx".to_string(),
            secret_client: None,
            actor: "claude-mcp".to_string(),
            scopes: EffectiveScopes::from_scopes([AuthScope::VaultRead, AuthScope::VaultWrite])?,
            credential_id: None,
        };
        Ok((pools, blobs, files_config, auth, root))
    }

    #[tokio::test]
    async fn store_direct_upload_validates_inputs_before_touching_db_or_blobs() -> anyhow::Result<()>
    {
        let (pools, local_blobs, cfg, auth, _root) = dummy_env()?;
        let blobs: Arc<dyn BlobStore> = local_blobs.clone();

        // 1. Empty bytes -> 400 BadRequest
        let err = store_direct_upload(
            &pools,
            &blobs,
            &cfg,
            &auth,
            DirectUploadRequest {
                place: PlaceRequest::default(),
                filename: "note.txt".to_string(),
                bytes: Vec::new(),
                mime_type: None,
                is_text: true,
                description: String::new(),
                reason: "test".to_string(),
            },
        )
        .await
        .err()
        .context("empty upload must fail")?;
        assert!(matches!(err, AppError::BadRequest(_)));

        // 2. Oversized bytes (> max_direct_upload_bytes) -> 413 PayloadTooLarge
        let err = store_direct_upload(
            &pools,
            &blobs,
            &cfg,
            &auth,
            DirectUploadRequest {
                place: PlaceRequest::default(),
                filename: "big.bin".to_string(),
                bytes: vec![b'x'; 2048],
                mime_type: None,
                is_text: false,
                description: String::new(),
                reason: "test".to_string(),
            },
        )
        .await
        .err()
        .context("oversized upload must fail")?;
        assert!(matches!(err, AppError::PayloadTooLarge(_)));

        // 3. Traversal-only / empty filename -> 400 BadRequest
        let err = store_direct_upload(
            &pools,
            &blobs,
            &cfg,
            &auth,
            DirectUploadRequest {
                place: PlaceRequest::default(),
                filename: "../../..".to_string(),
                bytes: b"hello".to_vec(),
                mime_type: None,
                is_text: true,
                description: String::new(),
                reason: "test".to_string(),
            },
        )
        .await
        .err()
        .context("traversal filename must fail")?;
        assert!(matches!(err, AppError::Validation(_)));

        // 4. Invalid explicit MIME type -> 400 BadRequest
        let err = store_direct_upload(
            &pools,
            &blobs,
            &cfg,
            &auth,
            DirectUploadRequest {
                place: PlaceRequest::default(),
                filename: "note.txt".to_string(),
                bytes: b"hello".to_vec(),
                mime_type: Some("bad mime".to_string()),
                is_text: true,
                description: String::new(),
                reason: "test".to_string(),
            },
        )
        .await
        .err()
        .context("invalid mime_type must fail")?;
        assert!(matches!(err, AppError::BadRequest(_)));

        let result = store_direct_upload(
            &pools,
            &blobs,
            &cfg,
            &auth,
            DirectUploadRequest {
                place: PlaceRequest::default(),
                filename: "note.txt".into(),
                bytes: b"hello".to_vec(),
                mime_type: None,
                is_text: true,
                description: String::new(),
                reason: "two\nlines".into(),
            },
        )
        .await;
        assert!(matches!(result, Err(AppError::Validation(_))));

        // Confirm zero blobs were written to disk
        assert!(local_blobs.list_all_local().await?.is_empty());
        Ok(())
    }
}
