//! The search by meaning. It compares vectors, and the caller brings the one of the query. Between these steps the caller
//! asks the model, so each step has a transaction of its own.

use myctx_caller::{Caller, ServiceError};
use myctx_types::{EmbeddingModelKey, RecordKind, RecordPrefix};
use sqlx::Row;

use crate::records::quotas;
use crate::search::documents::{
    DocumentListRow, SearchDocumentsQuery, SearchPreview, map_document_list_row, shown_page,
};
use crate::tx::UserTx;
use crate::{Database, from_sqlx};

/// The model that is active, with vectors that the caller can search. Only [`ready_model`] makes one.
pub struct ReadyModel {
    name: String,
    key: EmbeddingModelKey,
    trusted: bool,
}

impl ReadyModel {
    /// The profile that it has in the settings.
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn key(&self) -> &EmbeddingModelKey {
        &self.key
    }

    /// Whether its profile is `trusted_local`: a program on this machine that keeps all texts here. Not even such a model
    /// gets a sensitive text.
    pub fn trusted(&self) -> bool {
        self.trusted
    }
}

enum Selection<'a> {
    Active {
        default: Option<&'a EmbeddingModelKey>,
        trusted: bool,
    },
    Pinned {
        key: &'a EmbeddingModelKey,
        trusted: bool,
    },
}

async fn set_search_scope(
    tx: &mut UserTx,
    selection: Selection<'_>,
    q: &SearchDocumentsQuery,
) -> Result<Option<ReadyModel>, ServiceError> {
    let (key, trusted, resolve) = match selection {
        Selection::Active { default, trusted } => (default, trusted, true),
        Selection::Pinned { key, trusted } => (Some(key), trusted, false),
    };
    let scope: Option<(String, String, bool)> = sqlx::query_as(include_str!("meaning/scope.sql"))
        .bind(key.map(EmbeddingModelKey::as_str))
        .bind(trusted)
        .bind(resolve)
        .bind(&q.filter.space)
        .bind(q.filter.prefix.as_ref().map(RecordPrefix::as_str))
        .bind(q.filter.kind.map(RecordKind::as_str))
        .bind(&q.filter.tags)
        .bind(q.filter.archived().as_str())
        .fetch_optional(&mut **tx)
        .await
        .map_err(from_sqlx)?;
    scope
        .map(|(name, key, trusted)| {
            Ok(ReadyModel {
                name,
                key: EmbeddingModelKey::try_new(key)?,
                trusted,
            })
        })
        .transpose()
        .map_err(ServiceError::Internal)
}

/// The model to ask for the vector of this query. Nothing may be sent without one. `default` and `trusted` are those of
/// the settings, for an installation where no model is registered.
pub async fn ready_model(
    Database { pools, .. }: &Database,
    caller: &Caller,
    default: Option<EmbeddingModelKey>,
    trusted: bool,
    q: SearchDocumentsQuery,
) -> Result<Option<ReadyModel>, ServiceError> {
    pools
        .with_read_tx(caller, move |tx| {
            Box::pin(async move {
                let selection = Selection::Active {
                    default: default.as_ref(),
                    trusted,
                };
                let Some(model) = set_search_scope(tx, selection, &q).await? else {
                    return Ok(None);
                };
                let ready = sqlx::query_scalar::<_, bool>(include_str!("meaning/ready.sql"))
                    .bind(model.key.as_str())
                    .bind(myctx_types::FILE_EXTRACTOR_VERSION)
                    .bind(myctx_types::IMPORTED_OCR_VERSION)
                    .fetch_one(&mut **tx)
                    .await
                    .map_err(from_sqlx)?;
                Ok(ready.then_some(model))
            })
        })
        .await
}

/// Take the bytes of a query from the budget of the caller before it is sent. False if the budget does not allow it.
pub async fn reserve_query(
    Database { pools, .. }: &Database,
    caller: &Caller,
    bytes: usize,
) -> Result<bool, ServiceError> {
    quotas::reserve_embedding_bytes(pools, caller, None, bytes).await
}

/// The records that are closest to `vector`, which `model` made from the query.
pub async fn search_by_vector(
    Database { pools, .. }: &Database,
    caller: &Caller,
    q: SearchDocumentsQuery,
    model: ReadyModel,
    vector: Vec<f32>,
) -> Result<Vec<DocumentListRow>, ServiceError> {
    let rows = pools
        .with_read_tx(caller, move |tx| {
            Box::pin(async move {
                let selection = Selection::Pinned {
                    key: &model.key,
                    trusted: model.trusted,
                };
                set_search_scope(tx, selection, &q).await?;
                sqlx::query(include_str!("meaning/rank.sql"))
                    .bind(vector)
                    .bind(model.key.as_str())
                    .bind(q.sql_limit)
                    .bind(myctx_types::FILE_EXTRACTOR_VERSION)
                    .bind(myctx_types::IMPORTED_OCR_VERSION)
                    .fetch_all(&mut **tx)
                    .await
                    .map_err(from_sqlx)
            })
        })
        .await?;
    Ok(rows
        .into_iter()
        .map(|r| {
            let start_char: i32 = r.get("start_char");
            let end_char: i32 = r.get("end_char");
            let page: Option<i32> = r.get("page");
            let extractor: i32 = r.get("extractor");
            let mut row = map_document_list_row(r, true)?;
            row.page = shown_page(page, Some(extractor))?;
            // Nobody reads a sensitive text without an entry in its log.
            row.preview = (!row.sensitive).then_some(match page {
                None => SearchPreview::Passage {
                    start_char,
                    end_char,
                },
                Some(page) => SearchPreview::PagePassage {
                    extractor,
                    page,
                    start_char,
                    end_char,
                },
            });
            Ok(row)
        })
        .filter_map(|row: Result<_, ServiceError>| {
            row.map_err(
                |e| tracing::error!(error = %e, "left out a search result that cannot be read"),
            )
            .ok()
        })
        .collect())
}
