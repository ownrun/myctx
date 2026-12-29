use jiff::Timestamp;
use myctx_access::sharing::{CannotSee, FileToShare};
use myctx_access::{DocumentCircleRow, DocumentMemberRow};
use myctx_records::files::AttachedRecord;
pub use myctx_types::{AclRole, CircleAccess as CircleLinkAccess};
use myctx_types::{CircleName, MAX_BULK_ARCHIVE_IDS, RecordUuid, Username};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use strum::IntoStaticStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema, IntoStaticStr)]
#[serde(rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
#[schemars(inline)]
pub enum ManageCircleAction {
    Create,
    Update,
    Archive,
    Restore,
    AddMember,
    SetMemberRole,
    RemoveMember,
    Leave,
}

impl ManageCircleAction {
    pub fn as_str(self) -> &'static str {
        self.into()
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ManageCircleInput {
    pub action: ManageCircleAction,
    pub circle: String,
    pub description: Option<String>,
    /// Owners of the circle also own what is shared with it for writing.
    pub auto_co_own: Option<bool>,
    /// From `known_users` in `orient`.
    pub member: Option<String>,
    pub role: Option<AclRole>,
    pub reason: String,
    /// Only get the result.
    pub request_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema, IntoStaticStr)]
#[serde(rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
#[schemars(inline)]
pub enum ManageRecordAccessAction {
    AddMember,
    SetMemberRole,
    RemoveMember,
    Leave,
    LinkCircle,
    SetCircleAccess,
    UnlinkCircle,
}

impl ManageRecordAccessAction {
    pub fn as_str(self) -> &'static str {
        self.into()
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ManageRecordAccessInput {
    pub id: Option<String>,
    /// Instead of `id`: add, remove, link or unlink 1..=100, all or none.
    pub ids: Option<Vec<String>>,
    pub action: ManageRecordAccessAction,
    /// From `known_users` in `orient`.
    pub member: Option<String>,
    pub role: Option<AclRole>,
    pub circle: Option<String>,
    /// Of `circle`. `link_circle` without it gives `write`.
    pub access: Option<CircleLinkAccess>,
    pub reason: String,
    /// Only get the result.
    pub request_id: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct CircleMemberSummary {
    pub member: String,
    pub role: AclRole,
}

#[derive(Debug, Serialize)]
pub struct CircleSummary {
    pub name: String,
    pub description: String,
    pub my_role: AclRole,
    pub auto_co_own: bool,
    pub member_count: i64,
    pub document_count: i64,
    pub file_count: i64,
    pub members: Vec<CircleMemberSummary>,
}

#[derive(Debug, Serialize)]
pub struct ManageCircleOutput {
    pub circle: String,
    pub action: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_co_own: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archived_at: Option<Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub my_role: Option<AclRole>,
    pub members: Vec<CircleMemberSummary>,
}

#[derive(Debug, Serialize)]
pub struct ManageRecordAccessOutput {
    pub id: RecordUuid,
    pub action: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub my_access: Option<AclRole>,
    pub members: Vec<DocumentMemberRow>,
    pub circles: Vec<DocumentCircleRow>,
    pub sensitive: bool,
    /// Missing once the caller lost the record.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revision: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub files_not_shared: Option<AttachedFilesOutput>,
    /// Those that the removed person or circle can still see.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub files_still_shared: Option<AttachedFilesOutput>,
}

/// The answer for `ids`.
#[derive(Debug, Serialize)]
pub struct ShareManyOutput {
    pub action: &'static str,
    pub ids: Vec<RecordUuid>,
    /// Those that the person or circle had already. Their role did not change.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub already_shared_ids: Option<Vec<RecordUuid>>,
    /// Those that were not shared with them directly.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_shared_ids: Option<Vec<RecordUuid>>,
    pub note: &'static str,
}

/// Files attached to a document.
#[derive(Debug, Serialize)]
pub struct AttachedFilesOutput {
    pub count: usize,
    /// The first ones, as many as one call can change.
    pub files: Vec<AttachedFile>,
}

#[derive(Debug, Serialize)]
pub struct AttachedFile {
    pub id: RecordUuid,
    pub filename: String,
    pub revision: i32,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub sensitive: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archived_at: Option<Timestamp>,
    /// It is not theirs. A sensitive one can be shared if the person allows it.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub cannot_share: bool,
    /// They keep it when it is no longer shared with them, because they own it or a circle shows it too.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub cannot_stop: bool,
}

impl From<AttachedRecord> for AttachedFile {
    fn from(file: AttachedRecord) -> Self {
        Self {
            id: file.record.id,
            filename: file.record.title,
            revision: file.revision,
            sensitive: file.record.sensitive,
            archived_at: file.archived_at,
            cannot_share: false,
            cannot_stop: false,
        }
    }
}

impl From<FileToShare> for AttachedFile {
    fn from(found: FileToShare) -> Self {
        Self {
            id: found.file.id,
            filename: found.file.title,
            revision: found.revision,
            sensitive: found.file.sensitive,
            archived_at: found.archived_at,
            cannot_share: !found.can_share && !(found.file.sensitive && found.owned),
            cannot_stop: found.shared && !found.can_stop,
        }
    }
}

impl AttachedFilesOutput {
    const SHOWN: usize = MAX_BULK_ARCHIVE_IDS;

    /// `None` if there are none.
    pub fn new<F: Into<AttachedFile>>(files: Vec<F>) -> Option<Self> {
        (!files.is_empty()).then(|| Self {
            count: files.len(),
            files: files
                .into_iter()
                .take(Self::SHOWN)
                .map(Into::into)
                .collect(),
        })
    }
}

/// People and circles that can see the document but not the file on it.
#[derive(Debug, Serialize)]
pub struct CannotSeeOutput {
    pub members: Vec<Username>,
    pub circles: Vec<CircleName>,
}

impl CannotSeeOutput {
    /// `None` if everybody can see it.
    pub fn new(row: CannotSee) -> Option<Self> {
        (!row.members.is_empty() || !row.circles.is_empty()).then_some(Self {
            members: row.members,
            circles: row.circles,
        })
    }
}
