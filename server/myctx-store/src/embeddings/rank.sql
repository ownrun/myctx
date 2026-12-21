-- Both vector tables apply the search scope in RLS before scoring.
WITH visible AS (
    SELECT e.document_id,e.embedding,e.start_char,e.end_char,
           NULL::uuid AS file_id,NULL::text AS label,NULL::integer AS page_no,NULL::integer AS extractor
    FROM context.document_embeddings e WHERE e.model=$2
    UNION ALL
    SELECT t.document_id,t.embedding,t.start_char,t.end_char,t.file_id,t.label,t.page_no,t.extractor
    FROM context.target_embeddings t WHERE t.model=$2 AND t.extractor IN (0,$4,$5)
), scored AS NOT MATERIALIZED (
    SELECT v.document_id,v.file_id,v.label,v.page_no,v.extractor,v.start_char,v.end_char,
           -- The scalar subquery converts the query once even on a generic
           -- plan. The left cast is a no-op for native columns and also
           -- accepts arrays while a late pgvector install awaits migration.
           (v.embedding::public.vector OPERATOR(public.<=>) (SELECT $1::real[]::public.vector)) AS distance
    FROM visible v WHERE nullif(current_setting('myctx.embedding_search',true),'') IS NOT NULL
    -- Keep the distance expression below the cutoff without buffering
    -- every rejected passage. Flattening can evaluate it twice for hits.
    OFFSET 0
), per_target AS MATERIALIZED (
    SELECT DISTINCT ON (document_id,file_id,label) *
    FROM scored WHERE distance<=0.5
    ORDER BY document_id,file_id,label,distance,CASE WHEN extractor<>$5 THEN page_no END,start_char
), best AS MATERIALIZED (
    SELECT document_id,min(distance) AS distance FROM per_target GROUP BY document_id
    ORDER BY min(distance),document_id LIMIT $3
), hits AS MATERIALIZED (
    -- Recheck and classify only the actual winning source and page.
    SELECT t.*,CASE WHEN t.label IS NOT NULL THEN
      context.search_target_kind(t.document_id,t.file_id,t.label,t.page_no) END AS kind
    FROM per_target t JOIN best b USING (document_id)
), results AS (
    SELECT document_id,min(distance) AS distance,
           max(start_char) FILTER (WHERE label IS NULL) AS start_char,
           max(end_char) FILTER (WHERE label IS NULL) AS end_char,
           jsonb_agg(jsonb_strip_nulls(jsonb_build_object(
             'kind',kind,'file_id',file_id,'page',CASE WHEN extractor<>$5 THEN nullif(page_no,0) END,
             CASE WHEN kind='secret_field' THEN 'key' ELSE 'filename' END,label
           )) ORDER BY distance,kind,label,file_id) FILTER (WHERE kind IS NOT NULL) AS matches
    FROM hits WHERE label IS NULL OR kind IS NOT NULL GROUP BY document_id
)
SELECT i.id,i.space,i.title,b.start_char,b.end_char,
       i.tags,i.external_key,i.starts_on,i.ends_on,NULL::integer AS days_left,i.version,
       i.updated_at,i.updated_by,i.archived_at,context.my_document_access(i.id) AS my_access_level,
       false AS exact_title, (1-b.distance)::float8 AS score,'semantic'::text AS match_type,b.matches
-- Keep parent RLS and metadata lookups bounded by the result limit
-- even when a generic plan would prefer scanning all documents.
FROM results b CROSS JOIN LATERAL (
    SELECT * FROM context.documents WHERE id=b.document_id LIMIT 1
) i
ORDER BY b.distance,i.id
