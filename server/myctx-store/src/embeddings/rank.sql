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
    FROM scored WHERE distance<=(SELECT context.embedding_cutoff($2))
    ORDER BY document_id,file_id,label,distance,CASE WHEN extractor<>$5 THEN page_no END,start_char
), best AS MATERIALIZED (
    SELECT document_id,min(distance) AS distance FROM per_target GROUP BY document_id
    ORDER BY min(distance),document_id LIMIT $3
), results AS (
    -- The vector policies already verified the live source, including
    -- protected passage approval. Carry private references through fusion.
    -- Classify and format only those on the returned page.
    SELECT t.document_id,b.distance,
           max(t.start_char) FILTER (WHERE t.label IS NULL) AS start_char,
           max(t.end_char) FILTER (WHERE t.label IS NULL) AS end_char,
           jsonb_agg(jsonb_build_object(
             'file_id',t.file_id,'label',t.label,'page_no',t.page_no,
             'extractor',t.extractor,'distance',t.distance,
             'protected',(SELECT (nullif(current_setting('myctx.embedding_search',true),'')::jsonb->>'protected')::boolean)
           )) FILTER (WHERE t.label IS NOT NULL) AS semantic_evidence
    FROM per_target t JOIN best b USING (document_id)
    GROUP BY t.document_id,b.distance
)
SELECT i.id,i.space,i.title,b.start_char,b.end_char,
       i.tags,context.document_key(i.id,i.space,i.external_key) AS external_key,i.starts_on,i.ends_on,NULL::integer AS days_left,i.version,
       i.updated_at,context.person_name(i.updated_by) AS updated_by,i.archived_at,g.access_level AS my_access_level,
       false AS exact_title, (1-b.distance)::float8 AS score,'semantic'::text AS match_type,
       NULL::jsonb AS matches,b.semantic_evidence
-- Keep parent RLS and metadata lookups bounded by the result limit
-- even when a generic plan would prefer scanning all documents.
FROM results b JOIN context.search_document_levels() g ON g.doc=b.document_id
CROSS JOIN LATERAL (
    SELECT * FROM context.documents WHERE id=b.document_id LIMIT 1
) i
ORDER BY b.distance,i.id
