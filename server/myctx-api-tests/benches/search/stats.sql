WITH files AS (SELECT document_id,count(*) AS n FROM vault.files GROUP BY document_id),
targets AS (SELECT count(*) FILTER (WHERE page_no=0) AS names,
                   count(*) FILTER (WHERE page_no>0) AS passages FROM context.target_embeddings)
SELECT jsonb_build_object(
    'active',count(*) FILTER (WHERE archived_at IS NULL),
    'archived',count(*) FILTER (WHERE archived_at IS NOT NULL),
    'without_files',count(*) FILTER (WHERE archived_at IS NULL AND n IS NULL),
    'files',sum(n),'max_files',max(n),'heavy_files',sum(n) FILTER (WHERE n>20),
    'pages',(SELECT count(*) FROM vault.file_pages),
    'body_vectors',(SELECT count(*) FROM context.document_embeddings),
    'name_vectors',(SELECT names FROM targets),'page_vectors',(SELECT passages FROM targets),
    'circle_only',count(*) FILTER (WHERE c.document_id IS NOT NULL AND m.document_id IS NULL),
    'direct_only',count(*) FILTER (WHERE c.document_id IS NULL AND m.document_id IS NOT NULL),
    'both_grants',count(*) FILTER (WHERE c.document_id IS NOT NULL AND m.document_id IS NOT NULL))
FROM context.documents d LEFT JOIN files f ON d.id=f.document_id
LEFT JOIN context.document_circles c ON c.document_id=d.id
LEFT JOIN context.document_members m ON m.document_id=d.id AND m.role='read'
