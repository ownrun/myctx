-- Apply RLS, enrollment and live source permissions before scoring any vector.
WITH docs AS MATERIALIZED (
    SELECT i.id FROM context.items i WHERE ($6 OR i.archived_at IS NULL)
      AND ($3::text IS NULL OR i.space=$3 OR EXISTS (
          SELECT FROM context.item_circles c WHERE c.item_id=i.id AND c.circle=$3))
      AND ($4::text[] IS NULL OR i.tags @> $4)
), targets AS MATERIALIZED (
    SELECT e.*,context.search_target_kind(e.item_id,e.file_id,e.label,e.page_no) AS kind
    FROM context.target_embeddings e JOIN docs d ON d.id=e.item_id
    WHERE e.model=$2 AND e.extractor IN (0,$8,$9)
), visible AS MATERIALIZED (
    SELECT e.item_id,e.embedding,e.start_char,e.end_char,NULL::text AS kind,
           NULL::uuid AS file_id,NULL::text AS label,NULL::integer AS page_no
    FROM context.item_embeddings e JOIN docs d ON d.id=e.item_id WHERE e.model=$2
    UNION ALL
    SELECT t.item_id,t.embedding,t.start_char,t.end_char,t.kind,t.file_id,t.label,CASE WHEN t.extractor<>$9 THEN t.page_no END
    FROM targets t WHERE t.kind='file' OR ($7 AND t.kind IN ('secret_field','secret_file'))
), scored AS (
    SELECT v.*,(v.embedding::public.vector OPERATOR(public.<=>) $1::real[]::public.vector) AS distance
    FROM visible v
), per_target AS (
    SELECT DISTINCT ON (item_id,file_id,label) item_id,kind,file_id,label,page_no,start_char,end_char,distance
    FROM scored WHERE distance<=0.5
    ORDER BY item_id,file_id,label,distance,page_no,start_char
), best AS (
    SELECT item_id,min(distance) AS distance,
           max(start_char) FILTER (WHERE kind IS NULL) AS start_char,
           max(end_char) FILTER (WHERE kind IS NULL) AS end_char,
           jsonb_agg(jsonb_strip_nulls(jsonb_build_object(
             'kind',kind,'file_id',file_id,'page',nullif(page_no,0),
             CASE WHEN kind='secret_field' THEN 'key' ELSE 'filename' END,label
           )) ORDER BY distance,kind,label,file_id) FILTER (WHERE kind IS NOT NULL) AS matches
    FROM per_target GROUP BY item_id
)
SELECT i.id,i.space,i.title,substring(i.body FROM b.start_char+1 FOR least(260,b.end_char-b.start_char)) AS snippet,
       i.tags,i.external_key,i.starts_on,i.ends_on,NULL::integer AS days_left,i.version,
       i.updated_at,i.updated_by,i.archived_at,context.my_item_access(i.id) AS my_access_level,
       (1-b.distance)::float8 AS score,'semantic'::text AS match_type,b.matches
FROM best b JOIN context.items i ON i.id=b.item_id
ORDER BY b.distance,i.id LIMIT $5
