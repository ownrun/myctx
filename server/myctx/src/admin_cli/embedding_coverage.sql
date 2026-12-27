-- Owner-only aggregate. Count the union of sources writable by an enrolled
-- worker. Multiple writers for the same circle must not multiply coverage.
WITH writers AS (
    SELECT u.id, u.username AS space, e.include_files
    FROM context.users u JOIN context.embedding_users e ON e.user_id=u.id
    WHERE u.enabled
    UNION ALL
    SELECT u.id, c.circle, e.include_files AND c.include_files
    FROM context.users u JOIN context.embedding_users e ON e.user_id=u.id
    JOIN context.circle_members m ON m.user_id=u.id
    JOIN context.embedding_circles c ON c.circle=m.circle
    WHERE u.enabled AND context._circle_access_for_user(c.circle,u.id)>=2
), docs AS MATERIALIZED (
    SELECT d.id, d.archived_at IS NULL AND bool_or(w.include_files) AS files
    FROM context.documents d JOIN writers w ON w.space=d.space
    WHERE NOT ('no-embed'=ANY(d.tags)) AND context._account_document_access(d.id,w.id)>=2
    GROUP BY d.id
), files AS MATERIALIZED (
    SELECT e.document_id,f.id,f.filename,f.checksum FROM vault.entries e
    JOIN docs d ON d.id=e.document_id AND d.files
    JOIN vault.file_versions f ON f.entry_id=e.id AND f.replaced_at IS NULL
    WHERE e.archived_at IS NULL AND (NOT e.is_secret OR $2)
), targets AS (
    SELECT document_id,id AS file_id,filename AS label,0 AS page_no,0 AS extractor FROM files
    UNION ALL
    SELECT f.document_id,f.id,f.filename,p.page_no,p.extractor FROM files f
    JOIN vault.file_pages p ON p.file_id=f.id AND p.checksum=f.checksum
    WHERE p.body<>'' AND p.extractor IN ($3,$4)
    UNION ALL
    SELECT e.document_id,NULL,e.name,0,0 FROM vault.entries e JOIN docs d ON d.id=e.document_id AND d.files
    WHERE e.kind='field' AND e.archived_at IS NULL AND $2
), sources AS (
    SELECT EXISTS (SELECT FROM context.document_embeddings e
                   WHERE e.model=$1 AND e.document_id=d.id) AS ready FROM docs d
    UNION ALL
    SELECT EXISTS (SELECT FROM context.target_embeddings e WHERE e.document_id=t.document_id
        AND e.model=$1 AND e.file_id IS NOT DISTINCT FROM t.file_id AND e.label=t.label
        AND e.page_no=t.page_no AND e.extractor=t.extractor) FROM targets t
)
SELECT count(*),count(*) FILTER (WHERE NOT ready) FROM sources
