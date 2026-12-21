-- Re-read only the requested page under the caller's current RLS policies.
-- A changed version must never be sliced using offsets from an older body.
SELECT d.id,
       CASE p.kind
           WHEN 'headline' THEN context.document_headline(
               d.body, p.terms::tsquery, (SELECT languages FROM context.search_settings), b.passages)
           WHEN 'title' THEN left(d.body, 240)
           WHEN 'browse' THEN left(regexp_replace(d.body, '\s+', ' ', 'g'), 240)
           WHEN 'passage' THEN substring(d.body FROM p.start_char+1 FOR least(260,p.end_char-p.start_char))
       END AS snippet,
       context.keyword_evidence(d.id,p.evidence,$2,$3) AS matches
FROM jsonb_to_recordset($1) AS p(
    id uuid, version integer, kind text, terms text, start_char integer, end_char integer, evidence jsonb
)
-- Bound scalar document access checks to the requested IDs on generic plans.
CROSS JOIN LATERAL (
    SELECT id,body FROM context.documents WHERE id=p.id AND version=p.version LIMIT 1
) d
LEFT JOIN LATERAL (
    SELECT m AS passages FROM context.preview_passages m
    WHERE m.document_id=d.id AND p.kind='headline' LIMIT 1
) b ON true
