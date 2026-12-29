-- The policy of the chunks applies the search scope before scoring.
WITH scored AS NOT MATERIALIZED (
    SELECT c.record_id,c.extractor,c.page_no,c.start_char,c.end_char,
           -- The scalar subquery converts the query once even on a generic
           -- plan. The left cast is a no-op for native columns and also
           -- accepts arrays while a late pgvector install awaits migration.
           (c.embedding::public.vector OPERATOR(public.<=>) (SELECT $1::real[]::public.vector)) AS distance
    FROM context.record_chunks c
    WHERE c.model=$2 AND c.extractor IN (0,$4,$5)
      AND nullif(current_setting('myctx.embedding_search',true),'') IS NOT NULL
    -- Keep the distance expression below the cutoff without buffering
    -- every rejected passage. Flattening can evaluate it twice for hits.
    OFFSET 0
), nearest AS MATERIALIZED (
    SELECT DISTINCT ON (record_id) *
    FROM scored WHERE distance<=(SELECT context.embedding_cutoff($2))
    ORDER BY record_id,distance,page_no,start_char
), best AS MATERIALIZED (
    SELECT * FROM nearest ORDER BY distance,record_id LIMIT $3
)
SELECT i.id,i.kind,i.space,i.prefix,i.title,b.start_char,b.end_char,nullif(b.page_no,0) AS page,b.extractor,
       i.tags,context.record_key(i.id,i.space,i.external_key) AS external_key,i.starts_on,i.ends_on,
       floor(extract(epoch FROM (i.ends_on-now()))/86400)::integer AS days_left,i.revision,i.sensitive,i.updated_at,
       context.person_name(i.updated_by) AS updated_by,i.archived_at,
       context.my_record_access(i.id) AS my_access_level,true AS can_read,
       false AS exact_title,(1-b.distance)::float8 AS score,'semantic'::text AS match_type
-- Keep the lookups bounded by the result limit even when a generic plan would prefer scanning all records.
FROM best b CROSS JOIN LATERAL (
    SELECT * FROM context.records WHERE id=b.record_id LIMIT 1
) i
ORDER BY b.distance,i.id
