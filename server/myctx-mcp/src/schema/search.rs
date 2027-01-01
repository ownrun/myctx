use jiff::Timestamp;
use myctx_types::{
    AccountAccess, AclRole, ArchivedFilter, CircleName, ConnectedAccountName,
    ConnectedAccountStatusFilter, ConnectedAccountUuid, ConnectorKind, FileKind, PageNumber,
    RecordKind, RecordLevel, RecordPrefix, RecordUuid, SyncMode, SyncPart, Username,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use strum::IntoStaticStr;

use crate::schema::access::sharing::CircleSummary;
use crate::schema::connected_accounts::ConnectedAccountSearchHit;
use crate::schema::records::files::AttachedDocument;

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct OrientInput {
    pub space: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, IntoStaticStr)]
#[serde(rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
#[schemars(inline)]
pub(crate) enum SearchPlace {
    Myctx,
    ConnectedFiles,
    Mail,
}

impl SearchPlace {
    pub fn as_str(self) -> &'static str {
        self.into()
    }
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct SearchInput {
    /// Omit for the newest.
    pub query: Option<String>,
    #[serde(rename = "in")]
    pub places: Option<Vec<SearchPlace>>,
    /// Only this connected account, without `in`.
    pub account_id: Option<String>,
    /// `next_cursor` of one group, with the same inputs. Continues only that group.
    pub cursor: Option<String>,
    /// For `myctx` and for each account, 1..=30 (default 10).
    pub limit: Option<u32>,
    pub from: Option<String>,
    /// `YYYY-MM-DD`, inclusive.
    pub since: Option<String>,
    /// Exclusive.
    pub before: Option<String>,
    pub folder: Option<String>,
    /// Of the copy in myctx.
    pub status: Option<ConnectedAccountStatusFilter>,
    pub kind: Option<RecordKind>,
    pub space: Option<String>,
    /// This prefix and below.
    pub prefix: Option<String>,
    /// All of them.
    pub tags: Option<Vec<String>>,
    /// Default exclude.
    pub archived: Option<ArchivedFilter>,
    /// 1..=3650. Also what has ended, except travel.
    pub expiring_within_days: Option<i32>,
    /// Leaves out files that need approval.
    pub file_type: Option<FileKind>,
    /// Files on this document.
    pub document_id: Option<String>,
    /// Files on any document (true) or on none that you can find.
    pub attached: Option<bool>,
    /// Person or circle: what they can open. Your own name: what others share with you. Only in `myctx`, with `limit`, `cursor`, `archived`.
    pub shared_with: Option<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct TagEntry {
    pub space: String,
    pub tag: String,
    pub document_count: i64,
    pub file_count: i64,
}

#[derive(Debug, Serialize)]
pub(crate) struct PrefixEntry {
    pub space: String,
    pub prefix: RecordPrefix,
    pub document_count: i64,
    pub file_count: i64,
}

#[derive(Debug, Serialize)]
pub(crate) struct RecentRecordSummary {
    pub id: RecordUuid,
    pub kind: RecordKind,
    pub space: String,
    pub title: String,
    pub tags: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ends_on: Option<Timestamp>,
    pub revision: i32,
    pub updated_at: Timestamp,
}

#[derive(Debug, Serialize)]
pub(crate) struct ExpiringDocumentSummary {
    pub id: RecordUuid,
    pub kind: RecordKind,
    pub space: String,
    pub title: String,
    pub tags: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub starts_on: Option<Timestamp>,
    pub ends_on: Timestamp,
    pub days_left: i32,
    pub updated_at: Timestamp,
}

#[derive(Debug, Serialize)]
pub(crate) struct OrientConnectedAccountSummary {
    pub id: ConnectedAccountUuid,
    pub kind: ConnectorKind,
    pub name: ConnectedAccountName,
    pub access: AccountAccess,
    /// Missing if the assistant may not use it.
    #[serde(flatten)]
    pub details: Option<OrientAccountDetails>,
}

#[derive(Debug, Serialize)]
pub(crate) struct OrientAccountDetails {
    /// Those that `search` can take, if it can filter this connected account.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub folders: Option<Vec<SyncPart>>,
    pub sync_mode: SyncMode,
    pub enabled: bool,
    pub imported_count: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_sync_at: Option<Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_success_at: Option<Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// Tools take only the username, because two people can have the same name.
#[derive(Debug, Serialize)]
pub(crate) struct KnownUserEntry {
    pub member: Username,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub name: String,
}

/// Where the person sees or does what the assistant cannot. The same for everybody, so it tells the assistant nothing.
#[derive(Debug, Serialize)]
pub(crate) struct ConsolePages {
    pub trash: String,
    /// Missing if the server has them turned off.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connected_accounts: Option<String>,
    pub requests: String,
    pub assistants: String,
    /// What the assistants of the person changed.
    pub actions: String,
    pub account: String,
}

/// All that `orient` returns without `context:read`. It does not say that there is a selection.
#[derive(Debug, Serialize)]
pub(crate) struct OrientLimitsOutput {
    pub level: RecordLevel,
    pub console_pages: ConsolePages,
}

#[derive(Debug, Serialize)]
pub(crate) struct OrientOutput {
    /// The person that the assistant works for.
    pub username: String,
    pub allowed_spaces: Vec<String>,
    pub circles: Vec<CircleSummary>,
    /// Those that the person can see. Only `restore` of `manage_circle` works on them.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub archived_circles: Vec<CircleName>,
    /// People that a record can be shared with, first those from the circles of the person.
    pub known_users: Vec<KnownUserEntry>,
    /// There are more. Sharing also takes a name that is not in the list.
    pub people_truncated: bool,
    pub effective_scopes: Vec<String>,
    /// The person lets the assistant use only some records and circles.
    pub selected_only: bool,
    /// What the person lets the assistant do with ordinary records without asking, as far as its scopes allow it.
    pub level: RecordLevel,
    pub prefixes: Vec<PrefixEntry>,
    pub prefixes_truncated: bool,
    pub tags: Vec<TagEntry>,
    pub tags_truncated: bool,
    /// Without files that are on a document.
    pub recent_records: Vec<RecentRecordSummary>,
    pub expiring_soon: Vec<ExpiringDocumentSummary>,
    pub expiring_has_more: bool,
    /// What `search` can reach for this person.
    pub search_in: Vec<PlaceToSearch>,
    /// All of the person. Missing if there are none, or if the assistant may not see them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connected_accounts: Option<Vec<OrientConnectedAccountSummary>>,
    pub console_pages: ConsolePages,
}

#[derive(Debug, Serialize)]
pub(crate) struct SearchHit {
    pub id: RecordUuid,
    pub kind: RecordKind,
    pub space: String,
    pub prefix: RecordPrefix,
    pub title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snippet: Option<String>,
    pub tags: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub starts_on: Option<Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ends_on: Option<Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub days_left: Option<i32>,
    pub revision: i32,
    pub sensitive: bool,
    pub needs_approval: bool,
    pub updated_at: Timestamp,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archived_at: Option<Timestamp>,
    pub updated_by: String,
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    pub file: Option<FileHit>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub score: Option<f64>,
    /// The page of a file that matches.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page: Option<PageNumber>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub excerpt: Option<String>,
    /// Missing without words.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub match_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub my_access: Option<AclRole>,
}

/// What a list says about a file. Type and size are missing until the person approves.
#[derive(Debug, Serialize)]
pub(crate) struct FileHit {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    pub attached_to: Vec<AttachedDocument>,
}

/// A place and, if it is not myctx, the names of the connected accounts there.
#[derive(Debug, Serialize)]
pub(crate) struct PlaceToSearch {
    #[serde(rename = "in")]
    pub place: SearchPlace,
    pub speed: Speed,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub accounts: Vec<ConnectedAccountName>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Speed {
    Fast,
    Slow,
}

#[derive(Debug, Serialize)]
pub(crate) struct SearchOutput {
    /// One for myctx and one for each connected account. Their results cannot be put into one order.
    pub groups: Vec<SearchGroup>,
    /// The slow places that the person has and that this search left out.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub not_searched: Vec<PlaceToSearch>,
    /// Places from `in` without a connected account.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub not_connected: Vec<SearchPlace>,
}

#[derive(Debug, Serialize)]
pub(crate) struct SearchGroup {
    #[serde(rename = "in")]
    pub place: SearchPlace,
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    pub account: Option<SearchedAccount>,
    pub state: SearchState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Can be empty although there is a next page, because of `status`.
    pub hits: SearchHits,
    /// Missing at the end.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    /// Filters that this place does not have.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ignored: Vec<&'static str>,
    /// The search ended at its limit, so there may be more. Only a narrower one finds them.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub narrow_search: bool,
    /// `file_type` left out files that need approval.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub needs_approval_left_out: bool,
}

impl SearchGroup {
    pub fn of(place: SearchPlace, account: Option<SearchedAccount>) -> Self {
        Self {
            place,
            account,
            state: SearchState::Ok,
            error: None,
            hits: SearchHits::Items(Vec::new()),
            next_cursor: None,
            ignored: Vec::new(),
            narrow_search: false,
            needs_approval_left_out: false,
        }
    }

    pub fn without_hits(
        place: SearchPlace,
        account: SearchedAccount,
        state: SearchState,
        error: String,
    ) -> Self {
        Self {
            state,
            error: Some(error),
            ..Self::of(place, Some(account))
        }
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct SearchedAccount {
    pub account_id: ConnectedAccountUuid,
    pub account_name: ConnectedAccountName,
    /// The folder of a mailbox that was searched.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub folder: Option<SyncPart>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SearchState {
    Ok,
    TimedOut,
    Failed,
    NotAllowed,
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
pub(crate) enum SearchHits {
    Records(Vec<SearchHit>),
    Items(Vec<ConnectedAccountSearchHit>),
}
