WITH docs AS MATERIALIZED (
    SELECT i.id FROM context.documents i WHERE i.id=(SELECT context.embedding_work_document($4)) AND i.archived_at IS NULL
    AND context.file_embedding_access(i.space)>=2 AND context.my_document_access(i.id)>=2
    AND NOT ('no-embed'=ANY(i.tags)) AND to_regtype('public.vector') IS NOT NULL
), files AS MATERIALIZED (
    SELECT f.id,e.document_id,f.filename,f.checksum FROM vault.entries e JOIN docs d ON d.id=e.document_id
    JOIN vault.file_versions f ON f.entry_id=e.id AND f.replaced_at IS NULL
    WHERE e.archived_at IS NULL AND (NOT e.is_secret OR $1)
), targets AS (
    SELECT f.document_id, f.id AS file_id, f.filename AS label, 0 AS page_no, 0 AS extractor, f.checksum FROM files f
    UNION ALL
    SELECT f.document_id,f.id,f.filename,p.page_no,p.extractor,f.checksum FROM files f
    JOIN vault.file_pages p ON p.file_id=f.id AND p.checksum=f.checksum AND p.extractor IN ($2,$5)
    WHERE p.body<>''
    UNION ALL
    SELECT e.document_id,NULL,e.name,0,0,NULL FROM vault.entries e JOIN docs d ON d.id=e.document_id
    WHERE e.kind='field' AND e.archived_at IS NULL AND $1
), candidate AS (
    SELECT * FROM targets t
    -- A job has one parent. Bind that ID directly so a generic plan can
    -- probe the source index before applying the visibility policy.
    WHERE NOT EXISTS (SELECT FROM context.target_embeddings e WHERE e.document_id=(SELECT id FROM docs)
        AND e.model=$3 AND e.file_id IS NOT DISTINCT FROM t.file_id AND e.label=t.label
        AND e.page_no=t.page_no AND e.extractor=t.extractor)
    ORDER BY t.file_id,t.label,t.extractor,t.page_no LIMIT 1
)
SELECT c.*,coalesce(p.body,'') AS body FROM candidate c LEFT JOIN vault.file_pages p
ON p.file_id=c.file_id AND p.checksum=c.checksum AND p.extractor=c.extractor AND p.page_no=c.page_no
