//! Where a file may go, and who will see it there.
use core::fmt;

use jiff::Timestamp;
use myctx_sealing::Keys;
use myctx_types::{
    ExpectedRevision, RecordKind, RecordLevel, RecordPrefix, RecordText, RecordTitle, RecordUuid,
    SpaceName, Tag, UploadFilename, Username, VersionUuid,
};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use uuid::Uuid;

use crate::access::sharing::{CannotSee, cannot_see_new};
use crate::records::documents::save::{aliases_refused, normalize_search_aliases};
use crate::records::texts::{StoredText, key_error};
use crate::tx::UserTx;
use crate::{Caller, Database, ErrorCode, ServiceError};
use crate::{RowEntityUuid, RowValidated, from_sqlx};

/// What a new file can have besides its place, contents and text, like a new document.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NewFileDetails {
    /// Without it, the file name.
    pub title: Option<RecordTitle>,
    pub tags: Vec<String>,
    pub starts_on: Option<Timestamp>,
    pub ends_on: Option<Timestamp>,
    pub search_aliases: Vec<String>,
}

/// Where an upload goes.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum UploadPlace {
    /// A new file, on a document if there is one. Without a space it goes to the personal space, whose name can
    /// change before the upload ends.
    New {
        space: Option<SpaceName>,
        prefix: RecordPrefix,
        sensitive: bool,
        attach_to: Option<RecordUuid>,
        /// Links from before an upgrade have none.
        #[serde(default)]
        details: NewFileDetails,
    },
    /// New contents for the file that has this version now. They are refused if the file got others meanwhile.
    Replace { version: VersionUuid },
}

/// For the log of the server, which gets no text of a person.
impl fmt::Debug for UploadPlace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::New { attach_to, .. } => f
                .debug_struct("New")
                .field("attach_to", attach_to)
                .finish_non_exhaustive(),
            Self::Replace { version } => {
                f.debug_struct("Replace").field("version", version).finish()
            }
        }
    }
}

impl UploadPlace {
    /// What an upload link is for, as PostgreSQL compares it: the replaced version, the document or nothing.
    pub fn link_target(&self) -> Option<Uuid> {
        match self {
            Self::New { attach_to, .. } => attach_to.map(RecordUuid::into_uuid),
            Self::Replace { version } => Some(version.into_uuid()),
        }
    }
}

/// A file that gets new contents, and the revision of it that the person saw.
#[derive(Debug, Clone, Copy)]
pub struct FileToReplace {
    pub file: RecordUuid,
    revision: ExpectedRevision,
}

impl FileToReplace {
    pub fn parse(
        file: Option<RecordUuid>,
        revision: Option<i32>,
    ) -> Result<Option<Self>, ServiceError> {
        match (file, revision) {
            (None, None) => Ok(None),
            (Some(file), Some(revision)) => Ok(Some(Self {
                file,
                revision: ExpectedRevision::try_new(revision)?,
            })),
            _ => Err(ServiceError::Invalid(
                "`replace_file_id` and `expected_revision` belong together.".into(),
            )),
        }
    }
}

/// What a caller says about the place of an upload.
#[derive(Debug, Clone, Default)]
pub struct PlaceRequest {
    pub space: Option<SpaceName>,
    pub prefix: Option<RecordPrefix>,
    /// `None` if the caller did not say it. Only a new file takes an answer.
    pub sensitive: Option<bool>,
    pub attach_to: Option<RecordUuid>,
    pub details: NewFileDetails,
    pub replace: Option<FileToReplace>,
}

impl PlaceRequest {
    /// As [`UploadPlace::check_description`], before the place is known. Otherwise an assistant would first ask the
    /// person to allow a change that is refused anyway.
    pub fn check_description(&self, given: &RecordText) -> Result<(), ServiceError> {
        check_description(self.replace.is_some(), given)
    }

    /// Check that the caller may upload there, before any bytes are read. A new file goes to the personal space if
    /// no other was given, also when it is attached to a shared document, because attaching shares nothing. It gets
    /// the prefix of its document if both are in the same space.
    pub async fn resolve(
        self,
        Database { pools, .. }: &Database,
        caller: &Caller,
    ) -> Result<UploadPlace, ServiceError> {
        self.resolve_in_tx(&mut pools.begin_read_tx(caller).await?)
            .await
    }

    /// The place for an upload link, and who of its document will not see the file. Without a space, the file goes to
    /// `own_space`.
    pub async fn resolve_for_link(
        self,
        Database { pools, .. }: &Database,
        caller: &Caller,
        own_space: &str,
    ) -> Result<(UploadPlace, CannotSee), ServiceError> {
        let tx = &mut pools.begin_read_tx(caller).await?;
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

    async fn resolve_in_tx(self, tx: &mut UserTx) -> Result<UploadPlace, ServiceError> {
        let new_file = self
            .replace
            .is_none()
            .then_some((self.space.as_ref(), self.attach_to.is_some()));
        let uploader = require_uploader(tx, new_file).await?;
        if let Some(FileToReplace { file, revision }) = self.replace {
            if self.attach_to.is_some() || self.space.is_some() || self.prefix.is_some() {
                return Err(ServiceError::Invalid(
                    "A new version stays where the file is. Leave out the document, space and prefix."
                        .into(),
                ));
            }
            if self.sensitive.is_some() {
                return Err(ServiceError::Invalid(
                    "A new version stays as sensitive as the file is. Leave out `sensitive`."
                        .into(),
                ));
            }
            require_edit(tx, file, RecordKind::File).await?;
            let current = current_file(tx, file.into_uuid()).await?;
            if revision.into_inner() != current.revision {
                return Err(file_replaced());
            }
            return UploadPlace::Replace {
                version: current.version,
            }
            .with_details(self.details);
        }
        let document = match self.attach_to {
            Some(id) => Some(require_edit(tx, id, RecordKind::Document).await?),
            None => None,
        };
        let space = self
            .space
            .filter(|space| space.as_str() != uploader.personal_space);
        let place = space
            .as_ref()
            .map_or(uploader.personal_space.as_str(), SpaceName::as_str);
        let beside = document
            .as_ref()
            .filter(|document| document.space.as_str() == place)
            .map(|document| document.prefix.clone());
        let sensitive = self.sensitive == Some(true)
            || document.is_some_and(|document| document.only_sensitive);
        UploadPlace::New {
            prefix: self.prefix.or(beside).unwrap_or_default(),
            sensitive,
            attach_to: self.attach_to,
            space,
            details: NewFileDetails::default(),
        }
        .with_details(self.details)
    }
}

impl UploadPlace {
    /// Give a new file these details. A new version keeps those of the file.
    pub fn with_details(mut self, given: NewFileDetails) -> Result<Self, ServiceError> {
        match &mut self {
            Self::New {
                sensitive, details, ..
            } => {
                let search_aliases = normalize_search_aliases(&given.search_aliases)?;
                if *sensitive && !search_aliases.is_empty() {
                    return Err(aliases_refused());
                }
                *details = NewFileDetails {
                    tags: Tag::normalize_document_tags(&given.tags)?,
                    search_aliases,
                    ..given
                };
            }
            Self::Replace { .. } if given == NewFileDetails::default() => {}
            Self::Replace { .. } => {
                return Err(ServiceError::Invalid(
                    "A new version keeps the title, tags, dates and search aliases of the file. Change them on their own."
                        .into(),
                ));
            }
        }
        Ok(self)
    }

    /// The name for the uploaded contents: the title that was chosen for a new file, or the name of the uploaded file.
    pub fn file_name(&self, uploaded: &str, mime: &str) -> Result<String, ServiceError> {
        Ok(match self {
            Self::New {
                details:
                    NewFileDetails {
                        title: Some(title), ..
                    },
                ..
            } => UploadFilename::for_contents(title.as_str(), mime)?.into_inner(),
            _ => uploaded.to_owned(),
        })
    }

    /// A new version keeps the description of the file, so it refuses another one and does not drop it.
    pub fn check_description(&self, given: &RecordText) -> Result<(), ServiceError> {
        check_description(matches!(self, Self::Replace { .. }), given)
    }

    /// A description as the database keeps it until the file exists: readable, or encrypted for a sensitive file. A new
    /// version takes none. `file` stands for the file.
    pub fn store_description(
        &self,
        description: RecordText,
        file: VersionUuid,
        keys: &Keys,
    ) -> Result<StoredText, ServiceError> {
        self.check_description(&description)?;
        Ok(match self {
            Self::New {
                sensitive: true, ..
            } => StoredText::Sealed(keys.seal_upload(file, &description).map_err(key_error)?),
            Self::New { .. } => StoredText::Readable(description),
            Self::Replace { .. } => StoredText::Readable(RecordText::default()),
        })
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
        Database { pools, .. }: &Database,
        caller: &Caller,
    ) -> Result<UploadReaders, ServiceError> {
        let (space, sensitive) = match self {
            Self::New {
                space, sensitive, ..
            } => (space.clone(), *sensitive),
            Self::Replace { .. } => (None, false),
        };
        let version = self.replaced_version();
        pools
            .with_read_tx(caller, move |tx| {
                Box::pin(async move {
                    let row = sqlx::query(
                        "SELECT * FROM context.upload_readers(coalesce($1, context.acting_user()), $2)",
                    )
                    .bind(space.as_ref().map(SpaceName::as_str))
                    .bind(version.map(VersionUuid::into_uuid))
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(from_sqlx)?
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
    pub async fn preflight(
        &self,
        Database { pools, .. }: &Database,
        caller: &Caller,
    ) -> Result<(), ServiceError> {
        let place = self.clone();
        pools
            .with_read_tx(caller, move |tx| {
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
                            sensitive,
                            ..
                        } => require_document(tx, document, sensitive).await,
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

fn check_description(replaces: bool, given: &RecordText) -> Result<(), ServiceError> {
    if replaces && !given.as_ref().expose().trim().is_empty() {
        return Err(ServiceError::Invalid(
            "A new version keeps the description of the file. Change the description on its own."
                .into(),
        ));
    }
    Ok(())
}

fn unavailable() -> ServiceError {
    ServiceError::NotFound("The document or file is not available.".into())
}

fn file_replaced() -> ServiceError {
    ServiceError::tool(
        ErrorCode::VersionConflict,
        "Someone else changed the file first. Load it again.",
    )
}

#[derive(sqlx::FromRow)]
struct Uploader {
    may_upload: bool,
    personal_space: String,
}

/// Checked before any bytes are stored. `new_file` is the space of a new file and whether it goes to a document.
async fn require_uploader(
    tx: &mut UserTx,
    new_file: Option<(Option<&SpaceName>, bool)>,
) -> Result<Uploader, ServiceError> {
    let (space, attached) = new_file.unwrap_or_default();
    let caller: Uploader = sqlx::query_as(
        "SELECT s.may_upload, coalesce(context.acting_user(), '') AS personal_space,
                CASE WHEN s.may_upload AND $3
                  THEN context.check_may_add('file', coalesce($1, context.acting_user()), $2) END
         FROM (SELECT context.has_scope('vault:write') AS may_upload) s",
    )
    .bind(space.map(SpaceName::as_str))
    .bind(attached)
    .bind(new_file.is_some())
    .fetch_one(&mut **tx)
    .await
    .map_err(from_sqlx)?;
    if !caller.may_upload {
        return Err(ServiceError::tool(
            ErrorCode::VaultAccessDenied,
            "This sign-in does not allow adding or changing files.",
        ));
    }
    Ok(caller)
}

pub(crate) struct CurrentFile {
    pub id: RecordUuid,
    pub version: VersionUuid,
    pub revision: i32,
    /// If a version was asked for, whether its contents are still the current ones.
    same_contents: bool,
}

/// The file that still has the contents of this version, if the caller may replace it. Another title, text, tag or date
/// in the meantime is no conflict, because the new version keeps them.
pub(super) async fn file_to_replace(
    tx: &mut UserTx,
    version: VersionUuid,
) -> Result<CurrentFile, ServiceError> {
    let file = current_file(tx, version.into_uuid()).await?;
    require_edit(tx, file.id, RecordKind::File).await?;
    if !file.same_contents {
        return Err(file_replaced());
    }
    Ok(file)
}

/// The file with this ID, or with this ID of a version.
pub(super) async fn current_file(tx: &mut UserTx, id: Uuid) -> Result<CurrentFile, ServiceError> {
    let row = sqlx::query(
        "SELECT record_id, version_id, revision, same_contents FROM context.file_to_replace($1)",
    )
    .bind(id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(from_sqlx)?
    .ok_or_else(unavailable)?;
    Ok(CurrentFile {
        id: row.entity_uuid("record_id")?,
        version: row.entity_uuid("version_id")?,
        revision: row.get("revision"),
        same_contents: row.get("same_contents"),
    })
}

struct EditTarget {
    space: SpaceName,
    prefix: RecordPrefix,
    /// Nobody asks an assistant whether a file is sensitive, so what it adds to a sensitive document is.
    only_sensitive: bool,
}

/// Check the document of a new file again. It can have become sensitive after the upload was prepared, and then
/// PostgreSQL must not get the readable description.
pub(super) async fn require_document(
    tx: &mut UserTx,
    document: RecordUuid,
    sensitive: bool,
) -> Result<(), ServiceError> {
    let document = require_edit(tx, document, RecordKind::Document).await?;
    if document.only_sensitive && !sensitive {
        return Err(ServiceError::Conflict(
            "The document became sensitive after this upload was prepared. Start a new upload, and the file will be sensitive too."
                .into(),
        ));
    }
    Ok(())
}

/// Explain early why the caller cannot change a document or file. The change itself checks again.
async fn require_edit(
    tx: &mut UserTx,
    id: RecordUuid,
    kind: RecordKind,
) -> Result<EditTarget, ServiceError> {
    let row = sqlx::query(
        "SELECT r.space, r.prefix, r.sensitive AND context.is_assistant() AS only_sensitive, r.archived_at IS NOT NULL AS archived,
                context.my_record_access(r.id) >= 2 AS can_write, context.may_edit(r.id) AS may_edit
         FROM context.records r WHERE r.id = $1 AND r.kind = $2",
    )
    .bind(id.as_uuid())
    .bind(kind.as_str())
    .fetch_optional(&mut **tx)
    .await
    .map_err(from_sqlx)?
    .ok_or_else(unavailable)?;
    if !row.get::<bool, _>("can_write") {
        return Err(ServiceError::tool(
            ErrorCode::WriteAccessDenied,
            "You only have read access and cannot change it.",
        ));
    }
    if row.get("archived") {
        return Err(ServiceError::tool(
            ErrorCode::RecordArchived,
            "It is archived and cannot be changed.",
        ));
    }
    if !row.get::<bool, _>("may_edit") {
        return Err(ServiceError::approval_required(&[id], RecordLevel::Edit));
    }
    Ok(EditTarget {
        space: row.validated("space")?,
        prefix: row.validated("prefix")?,
        only_sensitive: row.get("only_sensitive"),
    })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use myctx_test_database::{begin_role_tx, isolated};
    use myctx_types::{EffectiveScopes, UserId};
    use sqlx::Connection as _;

    use super::*;
    use crate::db::DbPools;

    #[test]
    fn the_log_gets_no_text_of_a_person() -> anyhow::Result<()> {
        let document = RecordUuid::now_v7();
        let place = UploadPlace::New {
            space: Some(SpaceName::try_new("secret")?),
            prefix: RecordPrefix::try_new("Secret")?,
            sensitive: true,
            attach_to: Some(document),
            details: NewFileDetails {
                title: Some(RecordTitle::try_new("Secret")?),
                tags: vec!["secret".into()],
                search_aliases: vec!["secret".into()],
                ..Default::default()
            },
        };
        let logged = format!("{place:?}");
        assert!(logged.contains(&document.to_string()), "{logged}");
        assert!(!logged.to_lowercase().contains("secret"), "{logged}");
        Ok(())
    }

    /// The title of the document must not be looked up in a query of its own.
    #[tokio::test]
    #[ignore = "requires disposable PostgreSQL 18"]
    async fn the_place_on_a_document_needs_two_queries() -> anyhow::Result<()> {
        isolated(async |db| {
            let alice = UserId::from_non_nil(db.create_user("alice").await?)?;
            let mut tx = begin_role_tx(&db.admin, "myctx_request", alice).await?;
            let document: uuid::Uuid =
                sqlx::query_scalar("SELECT context.add_record('document', 'alice', 'Trip')")
                    .fetch_one(&mut *tx)
                    .await?;
            tx.commit().await?;
            let time = Duration::from_secs(10);
            let pools = DbPools::from_pools(db.admin.clone(), db.admin.clone(), time, time);
            #[expect(clippy::disallowed_methods, reason = "a caller of the test")]
            let caller = Caller::new(alice, EffectiveScopes::console_full(), "test");

            let mut tx = pools.begin_read_tx(&caller).await?;
            tx.clear_cached_statements().await?;
            let place = PlaceRequest {
                attach_to: Some(RecordUuid::from_non_nil(document)?),
                ..PlaceRequest::default()
            };
            place.resolve_in_tx(&mut tx).await?;
            let queries = tx.cached_statements_size();
            assert!((1..=2).contains(&queries), "{queries} queries");
            Ok(())
        })
        .await
    }
}
