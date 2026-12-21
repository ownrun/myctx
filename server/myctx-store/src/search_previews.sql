-- Re-read only the requested page under the caller's current RLS policies.
-- A changed version must never be sliced using offsets from an older body.
WITH requests AS MATERIALIZED (
    SELECT * FROM jsonb_to_recordset($1) AS p(
        id uuid, version integer, kind text, terms text, start_char integer, end_char integer,
        evidence jsonb, semantic_evidence jsonb
    )
), refs AS MATERIALIZED (
    SELECT p.id AS doc,h.* FROM requests p CROSS JOIN LATERAL
    jsonb_to_recordset(p.semantic_evidence) AS h(
        file_id uuid,label text,page_no integer,extractor integer,distance float8,protected boolean
    )
), classified AS MATERIALIZED (
    -- File identity includes its current parent and name. Protected names
    -- and pages still require the dedicated check with the real page number.
    SELECT r.*,CASE WHEN f.id IS NOT NULL THEN 'file'
                   WHEN r.protected THEN
                       nullif(context.search_target_kind(r.doc,r.file_id,r.label,r.page_no),'file')
               END AS kind
    FROM refs r LEFT JOIN context.search_ordinary_files(
        (SELECT array_agg(file_id) FROM refs WHERE file_id IS NOT NULL)
    ) f ON f.id=r.file_id AND f.document_id=r.doc AND f.filename=r.label
), semantic AS (
    SELECT doc,jsonb_agg(jsonb_strip_nulls(jsonb_build_object(
        'kind',kind,'file_id',file_id,'page',CASE WHEN extractor<>$4 THEN nullif(page_no,0) END,
        CASE WHEN kind='secret_field' THEN 'key' ELSE 'filename' END,label
    )) ORDER BY distance,kind,label,file_id) AS matches
    FROM classified WHERE kind IS NOT NULL GROUP BY doc
)
SELECT d.id,
       CASE p.kind
           WHEN 'headline' THEN context.document_headline(
               d.body, p.terms::tsquery, (SELECT languages FROM context.search_settings), b.passages)
           WHEN 'title' THEN left(d.body, 240)
           WHEN 'browse' THEN left(regexp_replace(d.body, '\s+', ' ', 'g'), 240)
           WHEN 'passage' THEN substring(d.body FROM p.start_char+1 FOR least(260,p.end_char-p.start_char))
       END AS snippet,
       context.keyword_evidence(d.id,p.evidence,$2,$3) AS matches,
       s.matches AS semantic_matches
FROM requests p LEFT JOIN semantic s ON s.doc=p.id
-- Bound scalar document access checks to the requested IDs on generic plans.
CROSS JOIN LATERAL (
    SELECT id,body FROM context.documents WHERE id=p.id AND version=p.version LIMIT 1
) d
LEFT JOIN LATERAL (
    SELECT m AS passages FROM context.preview_passages m
    WHERE m.document_id=d.id AND p.kind='headline' LIMIT 1
) b ON true
