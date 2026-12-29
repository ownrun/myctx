-- One piece of the record that still needs vectors: page 0 is its title and text, the others are pages of a file.
-- A long one gets them in several steps. The next one starts where the last chunk ends.
WITH job AS MATERIALIZED (
    SELECT r.id,r.title,t.body,v.id AS version_id
    FROM context.records r
    JOIN context.record_texts t ON t.record_id=r.id
    JOIN context.record_versions v ON v.record_id=r.id AND v.replaced_at IS NULL
    WHERE r.id=(SELECT context.embedding_work_record($1)) AND (r.kind='document' OR r.archived_at IS NULL)
      AND CASE r.kind WHEN 'file' THEN context.file_embedding_access(r.space)
          ELSE context.embedding_access(r.space) END >= 2
      AND context.my_record_access(r.id)>=2 AND NOT ('no-embed'=ANY(r.tags))
      AND to_regtype('public.vector') IS NOT NULL
), pages AS (
    SELECT id,version_id,0 AS extractor,0 AS page_no,title,body FROM job
    UNION ALL
    -- A name alone should never find a page.
    SELECT j.id,j.version_id,p.extractor,p.page_no,'',p.body
    FROM job j JOIN context.record_pages p ON p.version_id=j.version_id
    WHERE p.extractor IN ($3,$4) AND p.body<>''
)
SELECT p.*,coalesce(l.chunk_no+1,0) AS next_chunk,coalesce(l.end_char,0) AS indexed_to
FROM pages p LEFT JOIN LATERAL (
    SELECT c.chunk_no,c.end_char FROM context.record_chunks c
    WHERE c.version_id=p.version_id AND c.model=$2 AND c.extractor=p.extractor AND c.page_no=p.page_no
    ORDER BY c.chunk_no DESC LIMIT 1
) l ON true
WHERE l.end_char IS NULL OR l.end_char<length(p.body)
ORDER BY p.extractor,p.page_no LIMIT 1
