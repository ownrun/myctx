//! What people share with each other.
use std::collections::HashMap;

use myctx_access::check_access_once;
use myctx_caller::{Caller, ErrorCode, ServiceError};
use myctx_db::from_sqlx;
use myctx_db::tx::UserTx;
use myctx_types::{RecordUuid, SpaceName, Username};

use crate::Search;
use crate::documents::{DocumentListRow, load_file_counts, map_document_list_row};

/// The records of [`shared_with`] for one person, or `None` for the caller.
pub async fn shared_with_person(
    Search { pools, .. }: &Search,
    caller: &Caller,
    person: Option<&Username>,
    limit: i64,
    offset: i64,
) -> Result<Vec<DocumentListRow>, ServiceError> {
    let tx = &mut pools.begin_read_tx(caller).await?;
    let Some(person) = person else {
        return shared_with_in_tx(tx, None, limit, offset).await;
    };
    // An empty list would say that they see nothing.
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM context.user_directory WHERE username = $1)",
    )
    .bind(person.as_str())
    .fetch_one(&mut **tx)
    .await
    .map_err(from_sqlx)?;
    if !exists {
        return Err(ServiceError::tool(
            ErrorCode::NotFound,
            format!("There is no user `{person}`."),
        ));
    }
    let space = SpaceName::try_new(person.as_str())?;
    shared_with_in_tx(tx, Some(&space), limit, offset).await
}

/// The records of a person or circle that the caller can see too, also archived ones, newest first, and how many
/// files are on each. Without a name, the records in use that others share with the caller from spaces that are not
/// theirs.
pub async fn shared_with(
    Search { pools, .. }: &Search,
    caller: &Caller,
    with: Option<&SpaceName>,
    limit: i64,
    offset: i64,
) -> Result<(Vec<DocumentListRow>, HashMap<RecordUuid, i64>), ServiceError> {
    let mut tx = pools.begin_read_tx(caller).await?;
    let rows = shared_with_in_tx(&mut tx, with, limit, offset).await?;
    let ids: Vec<_> = rows.iter().map(|row| row.id).collect();
    let files = load_file_counts(&mut tx, &ids).await?;
    Ok((rows, files))
}

/// Only the records, without the counts of their files.
pub async fn shared_with_in_tx(
    tx: &mut UserTx,
    with: Option<&SpaceName>,
    limit: i64,
    offset: i64,
) -> Result<Vec<DocumentListRow>, ServiceError> {
    check_access_once(tx).await?;
    sqlx::query(
        "SELECT i.id, i.kind, i.space, i.prefix, i.title, NULL::text AS snippet, i.tags,
                context.record_key(i.id, i.space, i.external_key) AS external_key, i.starts_on, i.ends_on,
                floor(extract(epoch FROM (i.ends_on - now())) / 86400)::integer AS days_left,
                i.revision, i.sensitive, i.updated_at, context.person_name(i.updated_by) AS updated_by,
                i.archived_at, context.my_record_access(i.id) AS my_access_level, context.may_read(i.id) AS can_read
         FROM context.records i
         WHERE CASE WHEN $1::text IS NULL
           THEN i.archived_at IS NULL AND NOT EXISTS (SELECT FROM context.whoami() w WHERE i.space = ANY(w.allowed_spaces))
           ELSE i.id IN (
           SELECT m.record_id FROM context.record_members m JOIN context.user_directory u ON u.id = m.user_id
           WHERE u.username = $1
           UNION
           SELECT l.record_id FROM context.record_circles l
           -- A circle that the caller is not in is not among their circles, but still counts.
           WHERE NOT EXISTS (SELECT FROM context.circles c WHERE c.name = l.circle AND c.archived_at IS NOT NULL)
             AND (l.circle = $1 OR EXISTS (
               SELECT FROM context.circle_members m JOIN context.user_directory u ON u.id = m.user_id
               WHERE m.circle = l.circle AND u.username = $1))) END
         ORDER BY i.updated_at DESC, i.id DESC LIMIT $2 OFFSET $3",
    )
    .bind(with.map(SpaceName::as_str))
    .bind(limit)
    .bind(offset)
    .fetch_all(&mut **tx)
    .await
    .map_err(from_sqlx)?
    .into_iter()
    .map(|row| map_document_list_row(row, false))
    .collect()
}
