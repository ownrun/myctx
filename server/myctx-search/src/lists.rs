//! Lists of documents and files, with and without words to search for.

use myctx_database::search::lists::{
    ListQuery, Plan, RecordPage, browse, browse_with_tags, count_files,
};
use myctx_database::{Caller, ServiceError};
use myctx_types::RecordKind;

use crate::Search;
use crate::documents::query_search_documents;

/// One page of documents and files.
pub async fn list_records(
    search: &Search,
    caller: &Caller,
    q: ListQuery,
) -> Result<RecordPage, ServiceError> {
    let plan = Plan::new(q)?;
    match search_page(search, caller, &plan).await? {
        Some(page) => Ok(page),
        None => browse(&search.database, caller, &plan).await,
    }
}

/// The same for the console, with how many files are on each document and which tags the records have.
pub async fn list_with_tags(
    search: &Search,
    caller: &Caller,
    q: ListQuery,
) -> Result<RecordPage, ServiceError> {
    let plan = Plan::new(q)?;
    let Some(mut page) = search_page(search, caller, &plan).await? else {
        return browse_with_tags(&search.database, caller, &plan).await;
    };
    if page.rows.iter().any(|row| row.kind == RecordKind::Document) {
        count_files(&search.database, caller, &mut page.rows).await?;
    }
    Ok(page)
}

/// `None` without words to search for.
async fn search_page(
    search: &Search,
    caller: &Caller,
    plan: &Plan,
) -> Result<Option<RecordPage>, ServiceError> {
    let Some(words) = plan.search_query() else {
        return Ok(None);
    };
    let found = query_search_documents(search, caller, words, plan.shown()).await?;
    Ok(Some(plan.page(found)))
}
