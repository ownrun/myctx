-- Apply RLS, enrollment and live source permissions before scoring any vector.
WITH docs AS MATERIALIZED (
    SELECT i.id FROM context.documents i WHERE ($6 OR i.archived_at IS NULL)
      AND ($3::text IS NULL OR i.space=$3 OR EXISTS (
          SELECT FROM context.document_circles c WHERE c.document_id=i.id AND c.circle=$3))
      AND ($4::text[] IS NULL OR i.tags @> $4)
), targets AS MATERIALIZED (
    SELECT e.document_id,e.file_id,e.label,e.page_no,e.extractor,e.embedding,e.start_char,e.end_char
    FROM context.target_embeddings e JOIN docs d ON d.id=e.document_id
    WHERE e.model=$2 AND e.extractor IN (0,$8,$9)
), kinds AS MATERIALIZED (
    -- RLS already checked every vector. Classify each visible name and
    -- passage group once, keeping filename and content approvals separate.
    SELECT document_id,file_id,label,page_no>0 AS passage,
           context.search_target_kind(document_id,file_id,label,min(page_no)) AS kind
    FROM targets GROUP BY document_id,file_id,label,page_no>0
), visible AS (
    SELECT e.document_id,e.embedding,e.start_char,e.end_char,NULL::text AS kind,
           NULL::uuid AS file_id,NULL::text AS label,NULL::integer AS page_no
    FROM context.document_embeddings e JOIN docs d ON d.id=e.document_id WHERE e.model=$2
    UNION ALL
    SELECT t.document_id,t.embedding,t.start_char,t.end_char,k.kind,t.file_id,t.label,CASE WHEN t.extractor<>$9 THEN t.page_no END
    FROM targets t JOIN kinds k ON k.document_id=t.document_id AND k.label=t.label
        AND k.file_id IS NOT DISTINCT FROM t.file_id AND k.passage=(t.page_no>0)
    WHERE k.kind='file' OR ($7 AND k.kind IN ('secret_field','secret_file'))
), scored AS MATERIALIZED (
    SELECT v.document_id,v.kind,v.file_id,v.label,v.page_no,v.start_char,v.end_char,
           (v.embedding::public.vector OPERATOR(public.<=>) $1::real[]::public.vector) AS distance
    FROM visible v
), per_target AS (
    SELECT DISTINCT ON (document_id,file_id,label) document_id,kind,file_id,label,page_no,start_char,end_char,distance
    FROM scored WHERE distance<=0.5
    ORDER BY document_id,file_id,label,distance,page_no,start_char
), best AS (
    SELECT document_id,min(distance) AS distance,
           max(start_char) FILTER (WHERE kind IS NULL) AS start_char,
           max(end_char) FILTER (WHERE kind IS NULL) AS end_char,
           jsonb_agg(jsonb_strip_nulls(jsonb_build_object(
             'kind',kind,'file_id',file_id,'page',nullif(page_no,0),
             CASE WHEN kind='secret_field' THEN 'key' ELSE 'filename' END,label
           )) ORDER BY distance,kind,label,file_id) FILTER (WHERE kind IS NOT NULL) AS matches
    FROM per_target GROUP BY document_id
)
SELECT i.id,i.space,i.title,substring(i.body FROM b.start_char+1 FOR least(260,b.end_char-b.start_char)) AS snippet,
       i.tags,i.external_key,i.starts_on,i.ends_on,NULL::integer AS days_left,i.version,
       i.updated_at,i.updated_by,i.archived_at,context.my_document_access(i.id) AS my_access_level,
       false AS exact_title, (1-b.distance)::float8 AS score,'semantic'::text AS match_type,b.matches
FROM best b JOIN context.documents i ON i.id=b.document_id
ORDER BY b.distance,i.id LIMIT $5
