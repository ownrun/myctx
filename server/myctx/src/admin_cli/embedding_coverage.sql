-- How many pieces an enrolled person can index, and how many still need vectors. Page 0 is the title and text of a
-- record, the others are pages of a file. A long one counts when it has vectors to its end. A sensitive record counts
-- only for a model on this server.
WITH jobs AS MATERIALIZED (
    SELECT v.id AS version_id,length(t.body) AS size FROM context.records r
    JOIN context.record_texts t ON t.record_id=r.id
    JOIN context.record_versions v ON v.record_id=r.id AND v.replaced_at IS NULL
    WHERE (NOT r.sensitive OR $2) AND context.embedding_writer(r.id) IS NOT NULL
), pieces AS (
    SELECT version_id,0 AS extractor,0 AS page_no,size FROM jobs
    UNION ALL
    SELECT p.version_id,p.extractor,p.page_no,length(p.body) FROM jobs JOIN context.record_pages p USING (version_id)
    WHERE p.body<>'' AND p.extractor IN ($3,$4)
)
SELECT count(*),count(*) FILTER (WHERE NOT EXISTS (
    SELECT FROM context.record_chunks c WHERE c.model=$1 AND c.version_id=p.version_id
        AND c.extractor=p.extractor AND c.page_no=p.page_no AND c.end_char>=p.size)) FROM pieces p
