//! Explicit document links and ranked, deduplicated related documents.
use std::collections::HashSet;

use jiff::Timestamp;
use myctx_sealing::Keys;
use myctx_types::{
    DocumentLinkDirection, LinkRelation, RecordKind, RecordUuid, RelatedDocumentKind, SpaceName,
};
use sqlx::Row;
use uuid::Uuid;

use crate::access::{
    DocumentCircleRow, DocumentMemberRow, MemberOrder, check_access_once, load_document_acl_rows,
};
use crate::records::documents::links::load_document_links_by_dir;
use crate::records::texts::text;
use crate::tx::UserTx;
use crate::{
    Caller, Database, RowEntityUuid, RowTimestamp, RowValidated, ServiceError, from_sqlx,
    to_raw_uuids,
};

#[derive(Debug)]
pub struct DocumentRelations {
    pub document_id: RecordUuid,
    pub access: DocumentAccessSummary,
    pub links: Vec<DocumentLink>,
    pub related: Vec<RelatedDocument>,
}

#[derive(Debug)]
pub struct DocumentLink {
    pub direction: DocumentLinkDirection,
    pub relation: LinkRelation,
    pub note: String,
    pub created_by: String,
    pub created_at: Timestamp,
    pub document: LinkTarget,
}

#[derive(Debug)]
pub struct LinkTarget {
    pub id: RecordUuid,
    pub space: SpaceName,
    pub title: String,
    pub external_key: Option<String>,
    pub kind: RecordKind,
    pub revision: i32,
    pub updated_at: Timestamp,
    pub archived_at: Option<Timestamp>,
}

#[derive(Debug)]
pub struct DocumentAccessSummary {
    pub members: Vec<DocumentMemberRow>,
    pub circles: Vec<DocumentCircleRow>,
}

#[derive(Debug)]
pub struct RelatedDocument {
    pub id: RecordUuid,
    pub space: SpaceName,
    pub title: String,
    pub tags: Vec<String>,
    pub external_key: Option<String>,
    pub kind: RecordKind,
    pub revision: i32,
    pub updated_at: Timestamp,
    pub archived_at: Option<Timestamp>,
    pub relation_kind: RelatedDocumentKind,
    pub direction: Option<DocumentLinkDirection>,
    pub shared_tags: Vec<String>,
}
const MAX_RELATED_DOCUMENTS: usize = 12;
const MAX_PREDECESSOR_LIMIT: i64 = 5;
const MAX_REFERENCE_LIMIT: i64 = 5;
const MAX_SHARED_TAGS_CANDIDATES: i64 = 24;

pub async fn load(
    Database { pools, keys, .. }: &Database,
    caller: &Caller,
    document_id: RecordUuid,
) -> Result<Option<DocumentRelations>, ServiceError> {
    load_in_tx(&mut pools.begin_read_tx(caller).await?, document_id, keys).await
}

async fn load_in_tx(
    tx: &mut UserTx,
    document_id: RecordUuid,
    keys: &Keys,
) -> Result<Option<DocumentRelations>, ServiceError> {
    let target = sqlx::query(
        "SELECT r.id, r.space, t.body, t.sealed, r.tags,
                COALESCE(r.external_key, (
                  SELECT key FROM context.record_keys WHERE record_id = $1::uuid
                )) AS external_key
         FROM context.records r LEFT JOIN context.record_texts t ON t.record_id = r.id
         WHERE r.id = $1::uuid",
    )
    .bind(document_id.as_uuid())
    .fetch_optional(&mut **tx)
    .await
    .map_err(from_sqlx)?;

    let Some(target) = target else {
        return Ok(None);
    };

    // The related documents are looked for among all of them.
    check_access_once(tx).await?;
    let target_space: String = target.get("space");
    // Only someone who may read the text learns what it refers to.
    let target_body = text(keys, document_id, &target)?;
    let target_tags: Vec<String> = target.get("tags");
    let target_external_key: Option<String> = target.get("external_key");

    let (members, circles) =
        load_document_acl_rows(tx, document_id, MemberOrder::RoleThenUsername).await?;

    // Explicit typed directional links (`context.record_links` two-sided RLS).
    let (outgoing_links, incoming_links) =
        load_document_links_by_dir(tx, document_id, true).await?;
    let links: Vec<DocumentLink> = [
        (DocumentLinkDirection::Outgoing, outgoing_links),
        (DocumentLinkDirection::Incoming, incoming_links),
    ]
    .into_iter()
    .flat_map(|(direction, rows)| rows.into_iter().map(move |l| (direction, l)))
    .map(|(direction, l)| DocumentLink {
        direction,
        relation: l.relation,
        note: l.note,
        created_by: l.created_by,
        created_at: l.created_at,
        document: LinkTarget {
            id: l.document_id,
            space: l.space,
            title: l.title,
            external_key: l.external_key,
            kind: l.kind,
            revision: l.revision,
            updated_at: l.updated_at,
            archived_at: l.archived_at,
        },
    })
    .collect();

    let mut seen: HashSet<RecordUuid> = HashSet::new();
    seen.insert(document_id);
    let mut related: Vec<RelatedDocument> = Vec::with_capacity(MAX_RELATED_DOCUMENTS);

    let push_related = |rows: Vec<sqlx::postgres::PgRow>,
                        related: &mut Vec<RelatedDocument>,
                        seen: &mut HashSet<RecordUuid>,
                        relation_kind: RelatedDocumentKind,
                        direction: Option<DocumentLinkDirection>,
                        has_shared_tags: bool|
     -> Result<(), ServiceError> {
        let room = MAX_RELATED_DOCUMENTS.saturating_sub(related.len());
        let parsed: Vec<RelatedDocument> = rows
            .into_iter()
            .map(|r| {
                let id: RecordUuid = r.entity_uuid("id")?;
                Ok(RelatedDocument {
                    id,
                    space: r.validated("space")?,
                    title: r.get("title"),
                    tags: r.get("tags"),
                    external_key: r.get("external_key"),
                    kind: r.validated("kind")?,
                    revision: r.get("revision"),
                    updated_at: r.timestamp("updated_at"),
                    archived_at: r.opt_timestamp("archived_at"),
                    relation_kind,
                    direction,
                    shared_tags: if has_shared_tags {
                        r.get("shared_tags")
                    } else {
                        Vec::new()
                    },
                })
            })
            .collect::<Result<Vec<_>, ServiceError>>()?;
        related.extend(parsed.into_iter().filter(|d| seen.insert(d.id)).take(room));
        Ok(())
    };

    // Priority 1: Predecessor / replacement siblings sharing `external_key` (active + archived).
    if let Some(ref ext_key) = target_external_key
        && !ext_key.is_empty()
    {
        let pred_rows = sqlx::query(
            "SELECT id, space, title, tags, context.record_key(id, space, external_key) AS external_key,
                    kind, revision, updated_at, archived_at
             FROM context.records
             WHERE id <> $1::uuid
               AND id = ANY(ARRAY(
                 SELECT record_id FROM context.record_keys WHERE key = $2::text
                 UNION ALL
                 SELECT id FROM context.records WHERE external_key = $2::text
               ))
             ORDER BY archived_at NULLS FIRST, updated_at DESC, id DESC
             LIMIT $3",
        )
        .bind(document_id.as_uuid())
        .bind(ext_key)
        .bind(MAX_PREDECESSOR_LIMIT)
        .fetch_all(&mut **tx)
        .await
        .map_err(from_sqlx)?;
        push_related(
            pred_rows,
            &mut related,
            &mut seen,
            RelatedDocumentKind::Predecessor,
            None,
            false,
        )?;
    }

    // Priority 2a: Outgoing UUID references extracted from target body (PK lookup).
    if related.len() < MAX_RELATED_DOCUMENTS {
        let outgoing_uuids = extract_body_uuids(
            target_body
                .as_ref()
                .map_or("", |text| text.as_ref().expose()),
            document_id,
            MAX_REFERENCE_LIMIT as usize,
        );
        if !outgoing_uuids.is_empty() {
            let out_rows = sqlx::query(
                "SELECT id, space, title, tags, context.record_key(id, space, external_key) AS external_key,
                    kind, revision, updated_at, archived_at
                 FROM context.records
                 WHERE id = ANY($1::uuid[])
                   AND id <> $2::uuid
                 ORDER BY updated_at DESC, id DESC
                 LIMIT $3",
            )
            .bind(to_raw_uuids(&outgoing_uuids))
            .bind(document_id.as_uuid())
            .bind(MAX_REFERENCE_LIMIT)
            .fetch_all(&mut **tx)
            .await
            .map_err(from_sqlx)?;
            push_related(
                out_rows,
                &mut related,
                &mut seen,
                RelatedDocumentKind::Reference,
                Some(DocumentLinkDirection::Outgoing),
                false,
            )?;
        }
    }

    // Priority 2b: Incoming UUID references via the GIN index of `context.record_words`.
    if related.len() < MAX_RELATED_DOCUMENTS {
        let document_id_str = document_id.to_string();
        let in_rows = sqlx::query(
            "SELECT id, space, title, tags, context.record_key(id, space, external_key) AS external_key,
                    kind, revision, updated_at, archived_at
             FROM context.records
             WHERE id <> $1::uuid
               AND archived_at IS NULL
               AND id = ANY(ARRAY(
                 SELECT record_id FROM context.record_words
                 WHERE terms @@ phraseto_tsquery('simple', context.search_norm($2::text))
               ))
             ORDER BY updated_at DESC, id DESC
             LIMIT $3",
        )
        .bind(document_id.as_uuid())
        .bind(&document_id_str)
        .bind(MAX_REFERENCE_LIMIT)
        .fetch_all(&mut **tx)
        .await
        .map_err(from_sqlx)?;
        push_related(
            in_rows,
            &mut related,
            &mut seen,
            RelatedDocumentKind::Reference,
            Some(DocumentLinkDirection::Incoming),
            false,
        )?;
    }

    // Priority 3: Shared meaningful tags (excluding generic `"email"`).
    if related.len() < MAX_RELATED_DOCUMENTS {
        let meaningful_tags: Vec<String> = target_tags
            .into_iter()
            .filter(|t| t != "email" && t != "(untagged)")
            .collect();
        if !meaningful_tags.is_empty() {
            let tag_rows = sqlx::query(
                "SELECT
                   i.id, i.space, i.title, i.tags,
                   context.record_key(i.id, i.space, i.external_key) AS external_key,
                   i.kind, i.revision, i.updated_at, i.archived_at,
                   ARRAY(
                     SELECT t FROM unnest(i.tags) AS t
                     WHERE t = ANY($2::text[])
                     ORDER BY t
                   ) AS shared_tags
                 FROM context.records i
                 WHERE i.id <> $1::uuid AND i.kind = 'document'
                   AND i.archived_at IS NULL
                   AND i.tags && $2::text[]
                 ORDER BY
                   (SELECT COUNT(*) FROM unnest(i.tags) AS t WHERE t = ANY($2::text[])) DESC,
                   (i.space = $3::text) DESC,
                   i.updated_at DESC,
                   i.id DESC
                 LIMIT $4",
            )
            .bind(document_id.as_uuid())
            .bind(&meaningful_tags)
            .bind(&target_space)
            .bind(MAX_SHARED_TAGS_CANDIDATES)
            .fetch_all(&mut **tx)
            .await
            .map_err(from_sqlx)?;
            push_related(
                tag_rows,
                &mut related,
                &mut seen,
                RelatedDocumentKind::SharedTags,
                None,
                true,
            )?;
        }
    }

    Ok(Some(DocumentRelations {
        document_id,
        access: DocumentAccessSummary { members, circles },
        links,
        related,
    }))
}

/// Linear-time scanner extracting up to `max_count` distinct canonical hyphenated UUIDs
/// (`8-4-4-4-12` hex) from a document body, excluding `exclude`.
fn extract_body_uuids(body: &str, exclude: RecordUuid, max_count: usize) -> Vec<RecordUuid> {
    let bytes = body.as_bytes();
    if bytes.len() < 36 || max_count == 0 {
        return Vec::new();
    }
    let uuid_at = |start: usize| {
        let end = start + 36;
        let hyphens = [8, 13, 18, 23].iter().all(|at| bytes[start + at] == b'-');
        let left_ok = start == 0 || !bytes[start - 1].is_ascii_hexdigit();
        let right_ok = end == bytes.len() || !bytes[end].is_ascii_hexdigit();
        (hyphens && left_ok && right_ok)
            .then(|| {
                Uuid::try_parse_ascii(&bytes[start..end])
                    .ok()
                    .and_then(|u| RecordUuid::from_non_nil(u).ok())
            })
            .flatten()
    };
    let mut next = 0usize;
    let mut seen = HashSet::from([exclude]);
    std::iter::from_fn(|| {
        let last = bytes.len().checked_sub(36)?;
        let (start, uuid) = (next..=last).find_map(|at| Some((at, uuid_at(at)?)))?;
        next = start + 36;
        Some(uuid)
    })
    .filter(|uuid| seen.insert(*uuid))
    .take(max_count)
    .collect()
}

#[cfg(test)]
mod tests {
    use anyhow::Result;
    use sqlx::Executor as _;

    use super::*;
    use crate::search::documents::load_file_counts;
    use crate::workload::{StoreFixture, checks, with_many_records};
    #[test]
    fn extract_body_uuids_handles_dedup_self_exclusion_and_boundaries() -> anyhow::Result<()> {
        let self_id = RecordUuid::parse("019450a1-0000-7000-8000-000000000001")?;
        let ref_a = RecordUuid::parse("019450a1-0000-7000-8000-000000000002")?;
        let ref_b = RecordUuid::parse("019450a1-0000-7000-8000-000000000003")?;
        let ref_c = RecordUuid::parse("019450a1-0000-7000-8000-000000000004")?;

        let body = format!(
            "Self: {self_id}\nSee also [{ref_a}](documents/{ref_a}) and ({ref_b}).\n\
         Invalid hex boundary: f{ref_c} or {ref_c}a.\n\
         Valid third: {ref_c}"
        );
        assert_eq!(
            extract_body_uuids(&body, self_id, 5),
            vec![ref_a, ref_b, ref_c]
        );
        assert_eq!(extract_body_uuids(&body, self_id, 2), vec![ref_a, ref_b]);
        assert!(extract_body_uuids("no uuids here", self_id, 5).is_empty());
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires disposable PostgreSQL 18 and pgvector"]
    async fn one_document_checks_only_its_own_records() -> Result<()> {
        with_many_records(one_document).await
    }

    // What belongs to one document, and a document with a key, does not check the access to every other record.
    async fn one_document(env: &StoreFixture) -> Result<()> {
        let mut tx = env.begin_vault_tx().await?;
        let ids: Vec<Uuid> = sqlx::query_scalar(
            "INSERT INTO context.record_links(from_id,to_id,relation)
         SELECT d.id,f.id,'attachment' FROM context.records d, context.records f
         WHERE d.title='Review 2' AND f.title LIKE 'Scan 1%' RETURNING from_id",
        )
        .fetch_all(&mut *tx)
        .await?;
        let id: RecordUuid = ids[0].try_into()?;
        sqlx::query("SELECT context.set_record_key($1,'needle')")
            .bind(ids[0])
            .execute(&mut *tx)
            .await?;
        tx.execute("RESET ROLE; ANALYZE context.record_links; SET LOCAL track_functions='all'; SET LOCAL ROLE myctx_request")
        .await?;
        let before = checks(&mut tx).await?;
        let by_key: Uuid = sqlx::query_scalar(
            "SELECT d.id FROM context.find_record_by_key(context.acting_user(),'needle') f
         JOIN context.records d ON d.id=f.record_id",
        )
        .fetch_one(&mut *tx)
        .await?;
        assert_eq!(by_key, ids[0]);
        let found = checks(&mut tx).await?;
        assert!(
            found.0 - before.0 < 10,
            "{} checks for one key",
            found.0 - before.0
        );
        assert_eq!(
            load_file_counts(&mut tx, &[id]).await?[&id],
            ids.len() as i64
        );
        tx.execute("SET LOCAL myctx.keyword_search='off'").await?;
        assert!(load_in_tx(&mut tx, id, &Keys::default()).await?.is_some());
        let after = checks(&mut tx).await?;
        assert!(
            after.0 - found.0 < 50,
            "{} checks for one document",
            after.0 - found.0
        );
        tx.rollback().await?;
        Ok(())
    }
}
