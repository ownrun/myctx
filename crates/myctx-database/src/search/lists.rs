//! The one list of documents and files. A search in it has the same filters and pages.
use std::collections::{HashMap, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::ops::Range;

use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use myctx_types::{
    ArchivedFilter, ConnectedAccountPrefix, DocumentSortOrder as SortOrder, FileKind,
    MAX_QUERY_CHARS, OriginFilter, RecordKind, RecordPrefix, RecordUuid, SpaceName, Username,
};
use sqlx::Row;
use sqlx::postgres::PgArguments;
use sqlx::query::Query;

use crate::access::{check_access_each, check_access_once};
use crate::search::catalog::TagSummary;
use crate::search::documents::{
    DocumentListRow, SEARCH_CANDIDATES, SearchDocumentsQuery, SearchHits, load_file_counts,
    load_files, map_document_list_row,
};
use crate::tx::UserTx;
use crate::{Caller, Database, ErrorCode, ServiceError, from_sqlx};

const RELATED_TAGS_SLICE_LIMIT: i64 = 500;
const RELATED_TAGS_LIMIT: usize = 20;

/// Which records a list or a search holds. Those that were deleted are never in it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct RecordFilter {
    /// Without it, documents and files are in one list.
    pub kind: Option<RecordKind>,
    /// This personal space or circle.
    pub space: Option<String>,
    /// This prefix and what is below it.
    pub prefix: Option<RecordPrefix>,
    /// All of them.
    pub tags: Option<Vec<String>>,
    /// Without it, archived records are only in the list of what another person or a circle can open.
    pub archived: Option<ArchivedFilter>,
    /// Those that end within this many days or have ended, without trips that are over.
    pub expiring_within_days: Option<i32>,
    /// Only files. Those that the caller must ask for are left out, because the type is hidden too.
    pub file_type: Option<FileKind>,
    /// Only files on this document.
    pub document_id: Option<RecordUuid>,
    /// Only files that are on a document that the caller can find, or only the others.
    pub attached: Option<bool>,
    pub sensitive: Option<bool>,
    /// Only documents, because files come from no mailbox.
    pub origin: Option<OriginFilter>,
    pub connected_account_prefix: Option<ConnectedAccountPrefix>,
    pub shared_with: Option<SharedWith>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SharedWith {
    /// What others share with the caller from spaces that are not theirs.
    Me,
    /// What this person or circle can open, as far as the caller can find it too.
    Name(SpaceName),
}

impl SharedWith {
    pub fn new(name: SpaceName, caller: &Username) -> Self {
        if name.as_str() == caller.as_str() {
            Self::Me
        } else {
            Self::Name(name)
        }
    }
}

impl RecordFilter {
    pub(super) fn archived(&self) -> ArchivedFilter {
        self.archived.unwrap_or(match self.shared_with {
            Some(SharedWith::Name(_)) => ArchivedFilter::Include,
            Some(SharedWith::Me) | None => ArchivedFilter::Exclude,
        })
    }

    /// The vectors know only the other filters.
    pub fn works_by_meaning(&self) -> bool {
        let Self {
            kind: _,
            space: _,
            prefix: _,
            tags: _,
            archived: _,
            // A search with words refuses it.
            shared_with: _,
            expiring_within_days: None,
            file_type: None,
            document_id: None,
            attached: None,
            sensitive: None,
            origin: None,
            connected_account_prefix: None,
        } = self
        else {
            return false;
        };
        true
    }

    fn check(&self) -> Result<(), ServiceError> {
        const MAX_DAYS: i32 = 3_650;
        let only_files =
            self.file_type.is_some() || self.document_id.is_some() || self.attached.is_some();
        let error = if self.shared_with.is_some()
            && *self
                != (Self {
                    shared_with: self.shared_with.clone(),
                    archived: self.archived,
                    ..Self::default()
                }) {
            "`shared_with` is only valid with `limit`, `cursor` and `archived`.".to_owned()
        } else if only_files && self.kind == Some(RecordKind::Document) {
            "`file_type`, `document_id` and `attached` find only files, so omit `kind`.".to_owned()
        } else if self.attached == Some(false) && self.document_id.is_some() {
            "`attached: false` finds files on no document, so omit `document_id`.".to_owned()
        } else if let Some(days) = self.expiring_within_days
            && !(1..=MAX_DAYS).contains(&days)
        {
            format!("`expiring_within_days` must be between 1 and {MAX_DAYS}, not {days}.")
        } else {
            return Ok(());
        };
        Err(ServiceError::tool(ErrorCode::InvalidInput, error))
    }
}

#[derive(Debug, Clone, Default)]
pub struct ListQuery {
    /// Words to search for.
    pub query: Option<String>,
    pub filter: RecordFilter,
    /// Without it, the best matches of a search come first, then what ends first with `expiring_within_days`, and what
    /// changed last in every other list.
    pub sort: Option<SortOrder>,
    /// From `next_cursor`.
    pub cursor: Option<String>,
    pub limit: usize,
}

pub struct RecordPage {
    pub rows: Vec<DocumentListRow>,
    /// Tags that others of these records have. A list has them only in [`browse_with_tags`].
    pub related_tags: Vec<TagSummary>,
    /// Missing at the end.
    pub next_cursor: Option<String>,
    /// A search ended at its limit, so there may be more.
    pub narrow_search: bool,
    /// The type of some files is not known, because the caller has to ask before it reads them.
    pub needs_approval_left_out: bool,
}

/// Where a page starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Start {
    /// After this record in the order of changes. If records change or go away between two pages, none is skipped.
    After(Timestamp, RecordUuid),
    Number(usize),
}

/// A query that was checked, with the order and the start that it leads to.
pub struct Plan {
    query: Option<String>,
    filter: RecordFilter,
    sort: SortOrder,
    start: Start,
    limit: usize,
    /// Tells a cursor of these inputs from others. The limit may change.
    inputs: u64,
}

impl Plan {
    pub fn new(mut q: ListQuery) -> Result<Self, ServiceError> {
        // An empty one is no filter.
        q.filter.prefix = q.filter.prefix.filter(|prefix| !prefix.is_empty());
        q.filter.check()?;
        let query = q
            .query
            .map(|words| words.trim().to_owned())
            .filter(|words| !words.is_empty());
        let chars = query.as_deref().map_or(0, |words| words.chars().count());
        if chars > MAX_QUERY_CHARS {
            return Err(ServiceError::tool(
                ErrorCode::InvalidInput,
                format!("`query` must have at most {MAX_QUERY_CHARS} characters, not {chars}."),
            ));
        }
        if (query.is_some() || q.sort.is_some()) && q.filter.shared_with.is_some() {
            return Err(ServiceError::tool(
                ErrorCode::InvalidInput,
                "`shared_with` is only valid with `limit`, `cursor` and `archived`.",
            ));
        }
        let sort = match q.sort {
            None if query.is_some() => SortOrder::Relevance,
            None | Some(SortOrder::Relevance) if query.is_none() => {
                if q.filter.expiring_within_days.is_some() {
                    SortOrder::Expiring
                } else {
                    SortOrder::Updated
                }
            }
            Some(sort) => sort,
            None => SortOrder::Updated,
        };
        let mut hasher = DefaultHasher::new();
        (&query, &q.filter, sort).hash(&mut hasher);
        let inputs = hasher.finish();
        let start = q
            .cursor
            .map(|cursor| {
                read_cursor(&cursor, inputs).ok_or_else(|| {
                    ServiceError::tool(
                        ErrorCode::InvalidInput,
                        "`cursor` works only with the inputs that it came from. Omit it to start again.",
                    )
                })
            })
            .transpose()?
            .unwrap_or(Start::Number(0));
        Ok(Self {
            query,
            filter: q.filter,
            sort,
            start,
            limit: q.limit,
            inputs,
        })
    }

    /// What to search for, if the query has words. Every page ranks the same candidates, because their number changes
    /// their order.
    pub fn search_query(&self) -> Option<SearchDocumentsQuery> {
        Some(SearchDocumentsQuery {
            query: Some(self.query.clone()?),
            filter: self.filter.clone(),
            sort: self.sort,
            sql_limit: SEARCH_CANDIDATES,
        })
    }

    /// Which of the hits are on this page. There can be fewer.
    pub fn shown(&self) -> Range<usize> {
        self.number()..self.number().saturating_add(self.limit)
    }

    /// The page with these hits of [`Self::search_query`].
    pub fn page(&self, found: SearchHits) -> RecordPage {
        let Range { start, end } = self.shown();
        let related_tags = count_tags(&found.rows, self.filter.tags.as_deref().unwrap_or_default());
        let next_cursor = (found.rows.len() > end).then(|| self.cursor(Start::Number(end)));
        RecordPage {
            narrow_search: next_cursor.is_none() && found.at_limit,
            needs_approval_left_out: found.unreadable_left_out,
            rows: found
                .rows
                .into_iter()
                .skip(start)
                .take(self.limit)
                .collect(),
            related_tags,
            next_cursor,
        }
    }

    fn cursor(&self, next: Start) -> String {
        match next {
            Start::After(updated_at, id) => format!("{:016x},{updated_at},{id}", self.inputs),
            Start::Number(number) => format!("{:016x},{number}", self.inputs),
        }
    }

    fn number(&self) -> usize {
        match self.start {
            Start::Number(number) => number,
            Start::After(..) => 0,
        }
    }
}

fn read_cursor(cursor: &str, inputs: u64) -> Option<Start> {
    let (of, start) = cursor.split_once(',')?;
    if u64::from_str_radix(of, 16).ok()? != inputs {
        return None;
    }
    match start.split_once(',') {
        Some((updated_at, id)) => Some(Start::After(updated_at.parse().ok()?, id.parse().ok()?)),
        None => start.parse().ok().map(Start::Number),
    }
}

/// One page of documents and files. It does not look at the words of the plan: see [`Plan::search_query`].
pub async fn browse(
    Database { pools, .. }: &Database,
    caller: &Caller,
    plan: &Plan,
) -> Result<RecordPage, ServiceError> {
    browse_plan(&mut pools.begin_read_tx(caller).await?, plan).await
}

async fn browse_plan(tx: &mut UserTx, plan: &Plan) -> Result<RecordPage, ServiceError> {
    let mut page = load_page(tx, plan).await?;
    if plan.filter.file_type.is_some() {
        page.needs_approval_left_out = has_unreadable_files(tx, &plan.filter).await?;
    }
    // Only for the few records on the page, so a check of all would cost more.
    check_access_each(tx).await?;
    load_files(tx, &mut page.rows).await?;
    Ok(page)
}

/// The same for the console, with how many files are on each document and which tags the records have.
pub async fn browse_with_tags(
    Database { pools, .. }: &Database,
    caller: &Caller,
    plan: &Plan,
) -> Result<RecordPage, ServiceError> {
    let tx = &mut pools.begin_read_tx(caller).await?;
    let mut page = load_page(tx, plan).await?;
    page.related_tags = load_related_tags(tx, &plan.filter).await?;
    count_files_in_tx(tx, &mut page.rows).await?;
    check_access_each(tx).await?;
    load_files(tx, &mut page.rows).await?;
    Ok(page)
}

/// Note on each document how many files are on it, for the console.
pub async fn count_files(
    Database { pools, .. }: &Database,
    caller: &Caller,
    rows: &mut [DocumentListRow],
) -> Result<(), ServiceError> {
    count_files_in_tx(&mut pools.begin_read_tx(caller).await?, rows).await
}

async fn count_files_in_tx(
    tx: &mut UserTx,
    rows: &mut [DocumentListRow],
) -> Result<(), ServiceError> {
    let ids: Vec<_> = rows.iter().map(|row| row.id).collect();
    let counts = load_file_counts(tx, &ids).await?;
    rows.iter_mut()
        .for_each(|row| row.file_count = counts.get(&row.id).copied().unwrap_or(0));
    Ok(())
}

/// The conditions of [`RecordFilter`] on the record `i`, with the values from [`bind_filter`]. Search has the same ones
/// in `context.search_records`.
macro_rules! fits {
    () => {
        "i.deleted_at IS NULL
         AND ($1::text IS NULL OR i.kind = $1)
         AND ($2::text IS NULL OR i.space = $2 OR EXISTS (
           SELECT FROM context.record_circles ic WHERE ic.record_id = i.id AND ic.circle = $2))
         AND ($3::text IS NULL OR lower(i.prefix) = lower($3) OR starts_with(lower(i.prefix), lower($3) || '/'))
         AND ($4::text[] IS NULL OR i.tags @> $4)
         AND ($5::text = 'include' OR ($5 = 'only') = (i.archived_at IS NOT NULL))
         AND ($6::integer IS NULL OR i.ends_on IS NOT NULL
           AND floor(extract(epoch FROM (i.ends_on - now())) / 86400)::integer <= $6
           AND NOT ('travel' = ANY(i.tags) AND i.ends_on < now()))
         AND ($8::uuid IS NULL OR i.id IN (
           SELECT a.to_id FROM context.record_links a WHERE a.from_id = $8 AND a.relation = 'attachment'))
         AND ($9::boolean IS NULL OR i.kind = 'file' AND $9 = EXISTS (
           SELECT FROM context.record_links a WHERE a.to_id = i.id AND a.relation = 'attachment'))
         AND ($7::text IS NULL OR i.kind = 'file' AND EXISTS (
           SELECT FROM context.record_versions v
           WHERE v.record_id = i.id AND v.replaced_at IS NULL AND context.file_type(v.mime_type) = $7))
         AND ($10::boolean IS NULL OR i.sensitive = $10)
         AND ($11::text IS NULL
           OR i.kind = 'document' AND ($11 = 'email') = coalesce(starts_with(i.external_key, 'email:'), false))
         AND ($12::text IS NULL OR starts_with(i.external_key, $12))
         -- Empty for what others share with the caller.
         AND ($13::text IS NULL OR CASE WHEN $13 = ''
           THEN NOT EXISTS (SELECT FROM context.whoami() w WHERE i.space = ANY(w.allowed_spaces))
           ELSE i.id IN (
             SELECT m.record_id FROM context.record_members m JOIN context.user_directory u ON u.id = m.user_id
             WHERE u.username = $13
             UNION
             SELECT l.record_id FROM context.record_circles l
             -- A circle that the caller is not in is not among their circles, but still counts.
             WHERE NOT EXISTS (SELECT FROM context.circles c WHERE c.name = l.circle AND c.archived_at IS NOT NULL)
               AND (l.circle = $13 OR EXISTS (
                 SELECT FROM context.circle_members m JOIN context.user_directory u ON u.id = m.user_id
                 WHERE m.circle = l.circle AND u.username = $13))) END)"
    };
}

fn bind_filter<'q>(
    sql: &'static str,
    filter: &'q RecordFilter,
) -> Query<'q, sqlx::Postgres, PgArguments> {
    sqlx::query(sql)
        .bind(filter.kind.map(RecordKind::as_str))
        .bind(&filter.space)
        .bind(filter.prefix.as_ref().map(RecordPrefix::as_str))
        .bind(&filter.tags)
        .bind(filter.archived().as_str())
        .bind(filter.expiring_within_days)
        .bind(filter.file_type.map(FileKind::as_str))
        .bind(filter.document_id.map(RecordUuid::into_uuid))
        .bind(filter.attached)
        .bind(filter.sensitive)
        .bind(filter.origin.map(OriginFilter::as_str))
        .bind(
            filter
                .connected_account_prefix
                .as_ref()
                .map(ConnectedAccountPrefix::email_external_key_prefix),
        )
        .bind(filter.shared_with.as_ref().map(|with| match with {
            SharedWith::Me => "",
            SharedWith::Name(name) => name.as_str(),
        }))
}

async fn load_page(tx: &mut UserTx, plan: &Plan) -> Result<RecordPage, ServiceError> {
    macro_rules! browse_sql {
        ($order:literal) => {
            concat!(
                "SELECT i.id, i.kind, i.space, i.prefix, i.title,
                   (SELECT left(t.body, 240) FROM context.record_texts t WHERE t.record_id = i.id AND NOT i.sensitive) AS snippet,
                   i.tags, context.record_key(i.id, i.space, i.external_key) AS external_key, i.starts_on, i.ends_on,
                   floor(extract(epoch FROM (i.ends_on - now())) / 86400)::integer AS days_left,
                   i.revision, i.sensitive, i.updated_at, context.person_name(i.updated_by) AS updated_by, i.archived_at,
                   context.my_record_access(i.id) AS my_access_level, context.may_read(i.id) AS can_read
                 FROM context.records i
                 WHERE ",
                fits!(),
                " AND ($14::timestamptz IS NULL OR (i.updated_at, i.id) < ($14, $15::uuid))
                 ORDER BY ",
                $order,
                " LIMIT $16 OFFSET $17"
            )
        };
    }
    let sql = match plan.sort {
        SortOrder::Updated | SortOrder::Relevance => browse_sql!("i.updated_at DESC, i.id DESC"),
        SortOrder::Created => browse_sql!("i.created_at DESC, i.id DESC"),
        SortOrder::Title => browse_sql!("lower(i.title), i.id"),
        SortOrder::Expiring => browse_sql!("i.ends_on NULLS LAST, i.updated_at DESC, i.id DESC"),
        SortOrder::Version => browse_sql!("i.revision DESC, i.updated_at DESC, i.id DESC"),
    };
    let after = match plan.start {
        Start::After(updated_at, id) => Some((updated_at.to_sqlx(), id.into_uuid())),
        Start::Number(_) => None,
    };
    check_access_once(tx).await?;
    let mut rows = bind_filter(sql, &plan.filter)
        .bind(after.map(|(updated_at, _)| updated_at))
        .bind(after.map(|(_, id)| id))
        .bind(i64::try_from(plan.limit.saturating_add(1)).unwrap_or(i64::MAX))
        .bind(i64::try_from(plan.number()).unwrap_or(i64::MAX))
        .fetch_all(&mut **tx)
        .await
        .map_err(from_sqlx)?
        .into_iter()
        .map(|row| map_document_list_row(row, false))
        .collect::<Result<Vec<_>, _>>()?;
    if rows.is_empty()
        && let Some(SharedWith::Name(name)) = &plan.filter.shared_with
    {
        check_name(tx, name).await?;
    }
    let more = rows.len() > plan.limit;
    rows.truncate(plan.limit);
    let next_cursor = rows.last().filter(|_| more).map(|last| {
        plan.cursor(if plan.sort == SortOrder::Updated {
            Start::After(last.updated_at, last.id)
        } else {
            Start::Number(plan.number().saturating_add(plan.limit))
        })
    });
    Ok(RecordPage {
        rows,
        related_tags: Vec::new(),
        next_cursor,
        narrow_search: false,
        needs_approval_left_out: false,
    })
}

/// An empty list would say that they see nothing.
async fn check_name(tx: &mut UserTx, name: &SpaceName) -> Result<(), ServiceError> {
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM context.user_directory WHERE username = $1)
             OR EXISTS (SELECT FROM context.circles WHERE name = $1)
             -- A circle that the caller is not in, but that they see on a record.
             OR EXISTS (SELECT FROM context.record_circles WHERE circle = $1)",
    )
    .bind(name.as_str())
    .fetch_one(&mut **tx)
    .await
    .map_err(from_sqlx)?;
    if exists {
        return Ok(());
    }
    Err(ServiceError::tool(
        ErrorCode::NotFound,
        format!("There is no person or circle `{name}` that you can see."),
    ))
}

/// Whether files that fit the other filters are left out, because the caller cannot see their type.
async fn has_unreadable_files(
    tx: &mut UserTx,
    filter: &RecordFilter,
) -> Result<bool, ServiceError> {
    let any_type = RecordFilter {
        kind: Some(RecordKind::File),
        file_type: None,
        ..filter.clone()
    };
    let row = bind_filter(
        concat!(
            "SELECT EXISTS (SELECT FROM context.records i WHERE ",
            fits!(),
            " AND i.id IN (SELECT m.record_id FROM context.my_records() m WHERE NOT m.can_read)) AS found"
        ),
        &any_type,
    )
    .fetch_one(&mut **tx)
    .await
    .map_err(from_sqlx)?;
    Ok(row.get("found"))
}

/// The other tags of the records changed last.
async fn load_related_tags(
    tx: &mut UserTx,
    filter: &RecordFilter,
) -> Result<Vec<TagSummary>, ServiceError> {
    let rows = bind_filter(
        concat!(
            "WITH matched AS (
               SELECT i.tags FROM context.records i WHERE ",
            fits!(),
            "  ORDER BY i.updated_at DESC, i.id DESC LIMIT $14
             )
             SELECT t.tag, count(*) AS record_count
             FROM matched m CROSS JOIN LATERAL unnest(m.tags) t (tag)
             WHERE t.tag <> '(untagged)' AND ($4::text[] IS NULL OR t.tag <> ALL ($4))
             GROUP BY t.tag ORDER BY record_count DESC, t.tag LIMIT $15"
        ),
        filter,
    )
    .bind(RELATED_TAGS_SLICE_LIMIT)
    .bind(RELATED_TAGS_LIMIT as i64)
    .fetch_all(&mut **tx)
    .await
    .map_err(from_sqlx)?;
    Ok(rows
        .into_iter()
        .map(|row| TagSummary {
            tag: row.get("tag"),
            record_count: row.get("record_count"),
        })
        .collect())
}

/// The same for the hits of a search.
fn count_tags(rows: &[DocumentListRow], selected: &[String]) -> Vec<TagSummary> {
    let selected: HashSet<&str> = selected.iter().map(String::as_str).collect();
    let mut counts: HashMap<&str, i64> = HashMap::new();
    rows.iter()
        .flat_map(|row| &row.tags)
        .map(String::as_str)
        .filter(|tag| *tag != "(untagged)" && !selected.contains(tag))
        .for_each(|tag| *counts.entry(tag).or_default() += 1);
    let mut tags: Vec<_> = counts
        .into_iter()
        .map(|(tag, record_count)| TagSummary {
            tag: tag.to_owned(),
            record_count,
        })
        .collect();
    tags.sort_by(|a, b| {
        b.record_count
            .cmp(&a.record_count)
            .then_with(|| a.tag.cmp(&b.tag))
    });
    tags.truncate(RELATED_TAGS_LIMIT);
    tags
}

#[cfg(test)]
mod tests {
    use anyhow::Result;
    use myctx_types::{EffectiveScopes, SpaceName};
    use rstest::rstest;
    use sqlx::Executor as _;
    use sqlx::postgres::PgPoolOptions;

    use super::*;
    use crate::access::load_my_circles;
    use crate::workload::{
        DOCUMENTS, StoreFixture, begin_as, checks, with_many_records, with_store,
    };

    fn query(words: &str, kind: Option<RecordKind>) -> ListQuery {
        ListQuery {
            query: Some(words.into()),
            filter: RecordFilter {
                kind,
                ..RecordFilter::default()
            },
            limit: 10,
            ..ListQuery::default()
        }
    }

    #[rstest]
    #[case::number(Start::Number(20))]
    #[case::record(Start::After(Timestamp::UNIX_EPOCH, RecordUuid::now_v7()))]
    fn a_cursor_works_only_with_its_inputs(#[case] start: Start) -> anyhow::Result<()> {
        let file = Some(RecordKind::File);
        let cursor = Some(Plan::new(query("car", file))?.cursor(start));
        let again = |q: ListQuery| {
            Plan::new(ListQuery {
                cursor: cursor.clone(),
                ..q
            })
            .map(|plan| plan.start)
        };
        assert_eq!(again(query(" car", file))?, start);
        assert_eq!(
            again(ListQuery {
                limit: 20,
                ..query("car", file)
            })?,
            start
        );
        let others = [
            query("bike", file),
            query("car", None),
            ListQuery {
                sort: Some(SortOrder::Title),
                ..query("car", file)
            },
        ];
        assert!(others.into_iter().all(|other| again(other).is_err()));
        assert!(["", "1", "0,1", "x,1", ",,"].into_iter().all(|broken| {
            let q = ListQuery {
                cursor: Some(broken.into()),
                ..query("car", file)
            };
            Plan::new(q).is_err()
        }));
        Ok(())
    }

    #[test]
    fn an_empty_prefix_is_no_filter() -> anyhow::Result<()> {
        let list = |prefix, shared_with| ListQuery {
            filter: RecordFilter {
                prefix,
                shared_with,
                ..RecordFilter::default()
            },
            ..ListQuery::default()
        };
        let empty = || Some(RecordPrefix::default());
        assert_eq!(
            Plan::new(list(empty(), None))?.inputs,
            Plan::new(list(None, None))?.inputs
        );
        Plan::new(list(empty(), Some(SharedWith::Me)))?;
        Ok(())
    }

    #[rstest]
    #[case(1, 0)]
    #[case(3650, 3651)]
    fn expiry_limits_report_days(#[case] valid: i32, #[case] invalid: i32) -> Result<()> {
        let days = |n| RecordFilter {
            expiring_within_days: Some(n),
            ..RecordFilter::default()
        };
        days(valid).check()?;
        let Err(err) = days(invalid).check() else {
            anyhow::bail!("accepted {invalid} days");
        };
        assert_eq!(err.code(), ErrorCode::InvalidInput);
        assert_eq!(
            err.public_message(),
            format!("`expiring_within_days` must be between 1 and 3650, not {invalid}.")
        );
        Ok(())
    }

    #[test]
    fn a_long_query_reports_only_the_trimmed_character_count() -> Result<()> {
        let words = "雪".repeat(MAX_QUERY_CHARS);
        Plan::new(query(&format!("  {words}  "), None))?;
        let Err(err) = Plan::new(query(&format!("  {words}雪  "), None)) else {
            anyhow::bail!("accepted a query one character too long");
        };
        assert_eq!(err.code(), ErrorCode::InvalidInput);
        assert_eq!(
            err.public_message(),
            "`query` must have at most 500 characters, not 501."
        );
        Ok(())
    }

    #[test]
    fn filters_that_exclude_each_other_are_refused() -> anyhow::Result<()> {
        let id = Some(RecordUuid::now_v7());
        let with = Some(SharedWith::Me);
        let refused = [
            RecordFilter {
                kind: Some(RecordKind::Document),
                file_type: Some(FileKind::Pdf),
                ..RecordFilter::default()
            },
            RecordFilter {
                attached: Some(false),
                document_id: id,
                ..RecordFilter::default()
            },
            RecordFilter {
                shared_with: with.clone(),
                kind: Some(RecordKind::File),
                ..RecordFilter::default()
            },
        ];
        assert!(refused.iter().all(|filter| filter.check().is_err()));
        let sorted = ListQuery {
            filter: RecordFilter {
                shared_with: with.clone(),
                ..RecordFilter::default()
            },
            sort: Some(SortOrder::Title),
            ..ListQuery::default()
        };
        assert!(Plan::new(sorted).is_err());
        RecordFilter {
            shared_with: with,
            archived: Some(ArchivedFilter::Only),
            ..RecordFilter::default()
        }
        .check()?;
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires disposable PostgreSQL 18 and pgvector"]
    async fn a_list_checks_access_in_batches() -> Result<()> {
        with_many_records(async |env| {
            circle_lists(env).await?;
            lists(env).await
        })
        .await
    }

    #[tokio::test]
    #[ignore = "requires disposable PostgreSQL 18 and pgvector"]
    async fn lists_read_one_page() -> Result<()> {
        with_store(one_page).await
    }

    async fn version_scans(conn: &mut sqlx::PgConnection) -> Result<i64> {
        Ok(sqlx::query_scalar(
        "SELECT (pg_stat_get_xact_numscans(oid) + (SELECT sum(pg_stat_get_xact_numscans(indexrelid))
                                                   FROM pg_index WHERE indrelid = c.oid))::bigint
         FROM pg_class c WHERE oid = 'context.record_versions'::regclass",
    )
    .fetch_one(conn)
    .await?)
    }

    // A list checks access in batches, never for each record, whatever the filter.
    async fn lists(env: &StoreFixture) -> Result<()> {
        // The batch mode must end with the transaction, not stay on the pooled connection. Only a commit can leak it.
        let one = PgPoolOptions::new()
            .max_connections(1)
            .connect_with((*env.ephemeral_admin_pool.connect_options()).clone())
            .await?;
        one.execute("INSERT INTO context.users(username) VALUES ('bob')")
            .await?;
        let mut tx = begin_as(&one, env.alice_id, EffectiveScopes::console_full()).await?;
        // The newest files are on a document, and Bob can open many documents.
        tx.execute(
        "INSERT INTO context.record_links(from_id,to_id,relation)
         SELECT d.id,f.id,'attachment' FROM context.records d, context.records f
         WHERE d.title='Review 3' AND f.title LIKE 'Scan 20%';
         INSERT INTO context.record_members(record_id,user_id,role)
         SELECT r.id,context.resolve_user_id('bob'),'read' FROM context.records r WHERE r.title LIKE 'Review 1%';
         RESET ROLE; ANALYZE context.record_links; ANALYZE context.record_members;
         SET LOCAL track_functions='all'; SET LOCAL ROLE myctx_request",
    )
    .await?;
        let mut before = (checks(&mut tx).await?, version_scans(&mut tx).await?);
        let any = RecordFilter::default;
        let filters = [
            (any(), 20),
            // All records have a prefix, and an empty one is no filter.
            (
                RecordFilter {
                    prefix: Some(RecordPrefix::default()),
                    ..any()
                },
                20,
            ),
            (
                RecordFilter {
                    file_type: Some(FileKind::Pdf),
                    ..any()
                },
                20,
            ),
            (
                RecordFilter {
                    file_type: Some(FileKind::Image),
                    ..any()
                },
                0,
            ),
            (
                RecordFilter {
                    attached: Some(false),
                    ..any()
                },
                20,
            ),
            (
                RecordFilter {
                    attached: Some(true),
                    ..any()
                },
                20,
            ),
            (
                RecordFilter {
                    origin: Some(OriginFilter::Note),
                    ..any()
                },
                20,
            ),
            (
                RecordFilter {
                    shared_with: Some(SharedWith::Me),
                    ..any()
                },
                0,
            ),
            (
                RecordFilter {
                    shared_with: Some(SharedWith::Name(SpaceName::try_new("bob")?)),
                    ..any()
                },
                20,
            ),
        ];
        for (filter, rows) in filters {
            let (attached, origin) = (filter.attached, filter.origin);
            let what = format!("{filter:?}");
            let plan = Plan::new(ListQuery {
                filter,
                limit: 20,
                ..ListQuery::default()
            })?;
            let page = browse_plan(&mut tx, &plan).await?;
            assert_eq!(page.rows.len(), rows, "{what}");
            // Files come from no mailbox, so nobody wrote them as a note either.
            assert!(
                origin.is_none() || page.rows.iter().all(|row| row.kind == RecordKind::Document),
                "{what}"
            );
            assert!(
                page.rows
                    .iter()
                    .all(|row| row.file.is_some() == (row.kind == RecordKind::File)),
                "{what}"
            );
            assert!(
                attached.is_none_or(|on| page
                    .rows
                    .iter()
                    .filter_map(|row| row.file.as_ref())
                    .all(|file| file.attached_to.is_empty() != on)),
                "{what}"
            );
            let after = (checks(&mut tx).await?, version_scans(&mut tx).await?);
            // Only the details of the files that are shown check a record on its own.
            let single = after.0.0 - before.0.0;
            let batches = after.0.1 - before.0.1;
            // A type that no file has does not look up each file.
            let scans = after.1 - before.1;
            assert!(single <= 400, "{what}: {single} checks of single records");
            assert!(batches <= 10, "{what}: {batches} batches");
            assert!(scans <= 100, "{what}: {scans} scans of versions");
            before = after;
        }
        tx.execute("RESET ROLE").await?;
        let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *tx)
            .await?;
        tx.commit().await?;
        let after: (i32, Option<String>) = sqlx::query_as(
            "SELECT pg_backend_pid(), nullif(current_setting('myctx.keyword_search',true),'')",
        )
        .fetch_one(&one)
        .await?;
        assert_eq!(after, (pid, None));
        one.close().await;
        Ok(())
    }

    /// A list checks the access once and reads the texts of one page, however many records there are.
    async fn one_page(env: &StoreFixture) -> Result<()> {
        let mut tx = env.begin_vault_tx().await?;
        tx.execute("SELECT context.add_record('document', 'alice', 'Note ' || n) FROM generate_series(1, 300) n")
        .await?;
        tx.execute("RESET ROLE; SET LOCAL track_functions = 'all'; SET LOCAL ROLE myctx_request")
            .await?;
        let calls = "SELECT coalesce(sum(calls), 0)::bigint FROM pg_stat_xact_user_functions
                 WHERE funcname IN ('my_record_access', 'may_read', 'person_name', 'record_key')";
        let before: i64 = sqlx::query_scalar(calls).fetch_one(&mut *tx).await?;
        let list = ListQuery {
            filter: RecordFilter {
                space: Some("alice".into()),
                ..RecordFilter::default()
            },
            limit: 10,
            ..ListQuery::default()
        };
        assert_eq!(
            browse_plan(&mut tx, &Plan::new(list)?).await?.rows.len(),
            10
        );
        let after: i64 = sqlx::query_scalar(calls).fetch_one(&mut *tx).await?;
        // Each of the four once or twice for a row that is shown.
        assert!(
            (1..=100).contains(&(after - before)),
            "{} calls",
            after - before
        );
        Ok(())
    }

    // Lists and counts of a circle with all records check the access in batches.
    async fn circle_lists(env: &StoreFixture) -> Result<()> {
        let mut tx = env.begin_vault_tx().await?;
        tx.execute(
        "INSERT INTO context.circles(name) VALUES ('big_circle');
         INSERT INTO context.record_circles(record_id,circle,access) SELECT id,'big_circle','read' FROM context.records;
         RESET ROLE; ANALYZE context.record_circles; SET LOCAL track_functions='all'; SET LOCAL ROLE myctx_request",
    )
    .await?;
        let all = i64::from(DOCUMENTS);
        let start = checks(&mut tx).await?;
        let mine = load_my_circles(&mut tx).await?;
        assert_eq!((mine[0].document_count, mine[0].file_count), (all, all));
        let lists = checks(&mut tx).await?;
        tx.execute("SET LOCAL myctx.keyword_search='off'").await?;
        let shared = ListQuery {
            filter: RecordFilter {
                shared_with: Some(SharedWith::Name(SpaceName::try_new("big_circle")?)),
                ..RecordFilter::default()
            },
            limit: 10,
            ..ListQuery::default()
        };
        assert_eq!(
            browse_plan(&mut tx, &Plan::new(shared)?).await?.rows.len(),
            10
        );
        let page = checks(&mut tx).await?;
        [
            ("my circles", start, lists),
            ("what a circle can see", lists, page),
        ]
        .into_iter()
        .for_each(|(what, before, after)| {
            let single = after.0 - before.0;
            assert!(single <= 50, "{what}: {single} checks of single records");
        });
        tx.rollback().await?;
        Ok(())
    }
}
