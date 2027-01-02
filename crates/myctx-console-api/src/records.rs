use std::collections::BTreeMap;

use jiff::Timestamp;
use myctx_types::{
    AclRole, AuditReason, DocumentTitle, ExternalKey, LinkRelation, RecordPrefix, RecordText,
    RecordTitle, RecordUuid, Sha256Hex, ShortDescription, SpaceName, TextOf, VersionUuid,
};
pub use myctx_types::{DocumentLinkDirection, PreviewKind, RecordKind};
use serde::{Deserialize, Serialize};

use crate::access::{CannotSee, DocumentCircleView, DocumentMemberView, RecordRef};
use crate::{
    deserialize_opt_blank_as_none, deserialize_opt_query_i32, deserialize_opt_query_i64,
    deserialize_present,
};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentDetailQuery {
    /// An earlier version. Without it, the current one.
    #[serde(default, deserialize_with = "deserialize_opt_query_i32")]
    pub version: Option<i32>,
    /// Of a file. Without it, the contents if there is a text, else the description.
    #[serde(default)]
    pub text_of: Option<TextOf>,
    #[serde(default, deserialize_with = "deserialize_opt_query_i64")]
    pub text_offset: Option<i64>,
    #[serde(default, deserialize_with = "deserialize_opt_query_i64")]
    pub max_text_chars: Option<i64>,
}

/// One document or file, now or in an earlier version. For a file, the title is its name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentDocumentDetailResponse {
    pub id: RecordUuid,
    pub kind: RecordKind,
    pub space: SpaceName,
    pub prefix: RecordPrefix,
    pub title: String,
    /// One page of it, and `text_of` says what it is for a file.
    pub text: String,
    pub text_of: Option<TextOf>,
    pub text_truncated: bool,
    /// Missing at the end, and where the rest is only in the file itself.
    pub next_text_offset: Option<i32>,
    pub tags: Vec<String>,
    /// Missing for an earlier version.
    pub search_aliases: Option<Vec<String>>,
    pub external_key: Option<String>,
    pub starts_on: Option<Timestamp>,
    pub ends_on: Option<Timestamp>,
    pub days_left: Option<i32>,
    /// Counts the saved texts or contents, for people.
    pub version: i32,
    /// For a version that was asked for.
    pub change: Option<VersionChangeView>,
    /// Counts every change. A save names the revision that it is based on.
    pub revision: i32,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    pub archived_at: Option<Timestamp>,
    pub sensitive: bool,
    pub my_access: AclRole,
    pub members: Vec<DocumentMemberView>,
    pub circles: Vec<DocumentCircleView>,
    /// The attached files of a document that the person can see.
    pub files: Vec<ContentFileView>,
    /// The contents of a file.
    pub contents: Option<ContentFileView>,
    /// The documents that a file is attached to and that the person can see.
    pub attached_to: Vec<AttachedToView>,
    /// The mail that a document was imported from. A change of the text does not change it.
    pub mail: Option<MailView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailView {
    pub from: Option<String>,
    pub sent_at: Option<Timestamp>,
}

/// Who made a version, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionChangeView {
    pub changed_at: Timestamp,
    pub changed_by: String,
    pub change_reason: Option<String>,
}

/// A document that a file is on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachedToView {
    pub id: RecordUuid,
    pub title: String,
    pub archived_at: Option<Timestamp>,
    pub my_access: AclRole,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateDocumentRequest {
    pub title: DocumentTitle,
    #[serde(serialize_with = "myctx_secret::expose_in_json")]
    pub text: RecordText,
    /// The person's own space if omitted.
    pub space: Option<SpaceName>,
    #[serde(default)]
    pub sensitive: bool,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub reason: Option<AuditReason>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateContentDocumentRequest {
    pub expected_revision: i32,
    #[serde(default)]
    pub title: Option<RecordTitle>,
    #[serde(default, serialize_with = "myctx_secret::expose_option_in_json")]
    pub text: Option<RecordText>,
    #[serde(default)]
    pub tags: Option<Vec<String>>,
    /// An empty one removes it.
    #[serde(default)]
    pub prefix: Option<RecordPrefix>,
    /// `null` removes a date. Without the key it stays.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present"
    )]
    pub starts_on: Option<Option<Timestamp>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present"
    )]
    pub ends_on: Option<Option<Timestamp>>,
    /// Only for documents. Omit to keep the key or send `null` to remove it.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present"
    )]
    pub external_key: Option<Option<ExternalKey>>,
    /// Refused for a sensitive record.
    #[serde(default)]
    pub search_aliases: Option<Vec<String>>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub reason: Option<AuditReason>,
}

/// Archive or restore records, all or none.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeRecordsRequest {
    pub ids: Vec<RecordUuid>,
    /// The revisions that the page showed. If a record has another one now, nothing changes.
    #[serde(default)]
    pub expected_revisions: BTreeMap<RecordUuid, i32>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub reason: Option<AuditReason>,
}

/// Move records to the trash, all or none.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteRecordsRequest {
    pub ids: Vec<RecordUuid>,
    /// As in [`ChangeRecordsRequest`], for all of them.
    pub expected_revisions: BTreeMap<RecordUuid, i32>,
    /// From [`ConfirmView`](crate::access::ConfirmView), after the person confirmed it.
    #[serde(default)]
    pub seen: Option<Sha256Hex>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub reason: Option<AuditReason>,
}

/// The records of one call that archived, restored or marked them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangedRecordsResponse {
    pub records: Vec<RecordChangeView>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordChangeView {
    pub id: RecordUuid,
    pub revision: i32,
    /// False if it was like this already.
    pub changed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentDocumentMutationResponse {
    pub id: RecordUuid,
    pub revision: i32,
    pub archived_at: Option<Timestamp>,
    pub changed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateDocumentLinkRequest {
    pub to_id: RecordUuid,
    pub relation: LinkRelation,
    #[serde(default)]
    pub note: Option<ShortDescription>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub reason: Option<AuditReason>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentDocumentLinkMutationResponse {
    pub from_id: RecordUuid,
    pub to_id: RecordUuid,
    pub relation: LinkRelation,
    pub note: String,
    pub created_by: String,
    pub created_at: Timestamp,
    /// After attaching a file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cannot_see: Option<CannotSee>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteDocumentLinkRequest {
    pub to_id: RecordUuid,
    pub relation: LinkRelation,
    #[serde(default)]
    pub direction: Option<DocumentLinkDirection>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub reason: Option<AuditReason>,
}

/// One version of a file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentFileView {
    pub id: RecordUuid,
    pub version_id: VersionUuid,
    pub version: i32,
    pub revision: i32,
    pub sensitive: bool,
    /// Of the person for the file, which can differ from the document that it is on.
    pub my_access: AclRole,
    pub filename: String,
    /// Also empty in a list if the file is sensitive.
    pub description: String,
    pub mime_type: String,
    pub external_uri: Option<String>,
    pub size_bytes: Option<u64>,
    pub downloadable: bool,
    pub preview_kind: Option<PreviewKind>,
    pub created_at: Timestamp,
    pub archived_at: Option<Timestamp>,
}

/// Restore a version as a new one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VersionMutationRequest {
    pub expected_revision: i32,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub reason: Option<AuditReason>,
}

/// Move an earlier version to the trash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteVersionRequest {
    pub expected_revision: i32,
    /// From [`ConfirmView`](crate::access::ConfirmView), after the person confirmed it.
    #[serde(default)]
    pub seen: Option<Sha256Hex>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub reason: Option<AuditReason>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetSensitiveRequest {
    pub ids: Vec<RecordUuid>,
    /// As in [`ChangeRecordsRequest`]. Making records ordinary needs all of them.
    #[serde(default)]
    pub expected_revisions: BTreeMap<RecordUuid, i32>,
    pub sensitive: bool,
    /// From [`ConfirmView`](crate::access::ConfirmView), after the person confirmed it. Only to make records ordinary.
    #[serde(default)]
    pub seen: Option<Sha256Hex>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub reason: Option<AuditReason>,
}

/// A file on a document that the person owns, so the console offers to change it too.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachedRecordView {
    #[serde(flatten)]
    pub record: RecordRef,
    pub revision: i32,
    pub archived: bool,
    /// The titles of the other documents that it is on and that the person can see.
    pub also_on: Vec<String>,
    /// The other people and the circles that it is shared with.
    pub shared_with: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteRecordResponse {
    /// Until then, an owner can restore what was deleted.
    pub purge_at: Timestamp,
}

/// A record in the trash, or one earlier version of a record that is not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrashEntryView {
    pub id: RecordUuid,
    pub version_id: Option<VersionUuid>,
    pub version: Option<i32>,
    pub kind: RecordKind,
    pub title: String,
    pub space: SpaceName,
    pub prefix: RecordPrefix,
    pub deleted_at: Option<Timestamp>,
    pub deleted_by: String,
    pub purge_at: Timestamp,
    /// Somebody else owns it too, so it cannot be deleted for good before that.
    pub other_owners: bool,
}

/// The details of "not found" for an owner of a deleted record, who can restore it until then.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct InTrashView {
    pub purge_at: Timestamp,
}

/// What should be gone already, because the clean-up did not run.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverdueTrashView {
    pub records: i64,
    pub versions: i64,
    pub since: Option<Timestamp>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrashResponse {
    pub entries: Vec<TrashEntryView>,
    pub overdue: OverdueTrashView,
}

/// Without a version, the whole record.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RestoreFromTrashRequest {
    pub version_id: Option<VersionUuid>,
}

/// Such as "You and Dad (dad) can open it."
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhoCanOpenResponse {
    pub who_can_open: String,
}

/// Delete for good what the person saw in the trash. Without a version, the whole record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteNowRequest {
    #[serde(default)]
    pub version_id: Option<VersionUuid>,
    /// As in the list. It differs if somebody restored it and deleted it again in the meantime.
    pub purge_at: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentDocumentVersionsResponse {
    pub record_id: RecordUuid,
    pub current_version: i32,
    /// For the next change of the record.
    pub revision: i32,
    pub hidden_earlier_versions: bool,
    /// Such as "You and Dad (dad) can open it."
    pub who_can_open: String,
    pub versions: Vec<ContentVersionSummary>,
}

/// The contents of one version of a file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionContentsView {
    pub mime_type: String,
    pub size_bytes: Option<u64>,
    pub external_uri: Option<String>,
    pub downloadable: bool,
    pub preview_kind: Option<PreviewKind>,
}

/// What a record was like: title, text, tags and dates, and the contents of a file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentVersionSummary {
    pub version_id: VersionUuid,
    pub version: i32,
    pub changed_at: Timestamp,
    pub changed_by: String,
    pub actor_app: Option<String>,
    pub change_reason: Option<String>,
    pub changed_fields: Vec<String>,
    pub title: String,
    /// Missing in an old version of a file, which does not know its tags and dates.
    pub tags: Option<Vec<String>>,
    pub starts_on: Option<Timestamp>,
    pub ends_on: Option<Timestamp>,
    /// Zero for a sensitive text, because PostgreSQL cannot count its characters.
    pub body_chars: i32,
    pub contents: Option<VersionContentsView>,
    /// Who cannot read it now, but could after a restore, in a sentence.
    pub new_readers: Option<String>,
}
