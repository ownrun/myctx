-- Read only the records of the page that is shown, under the caller's current policies. A changed record must never
-- be sliced with offsets from an older text.
WITH requests AS MATERIALIZED (
    SELECT * FROM jsonb_to_recordset($1) AS p(
        id uuid, revision integer, kind text, terms text, start_char integer, end_char integer,
        page integer, extractor integer
    )
)
SELECT d.id,
       CASE p.kind
           WHEN 'headline' THEN context.record_headline(
               t.body, p.terms::tsquery, (SELECT languages FROM context.search_settings), b.passages,
               context.later_match(d.id, p.terms::tsquery))
           WHEN 'title' THEN left(t.body, 240)
           WHEN 'browse' THEN left(regexp_replace(left(t.body, 1000), '[ \t]+', ' ', 'g'), 240)
           WHEN 'passage' THEN substring(t.body FROM p.start_char+1 FOR least(260,p.end_char-p.start_char))
       END AS snippet,
       CASE p.kind
           WHEN 'page' THEN context.page_match(d.id,p.extractor,p.page,$2)
           WHEN 'page_passage' THEN (
               SELECT substring(f.body FROM p.start_char+1 FOR least(260,p.end_char-p.start_char))
               FROM context.record_pages f JOIN context.record_versions v ON v.id=f.version_id
               WHERE v.record_id=d.id AND v.replaced_at IS NULL AND f.extractor=p.extractor AND f.page_no=p.page)
       END AS excerpt
FROM requests p
-- Bound the access checks to the requested IDs on generic plans.
CROSS JOIN LATERAL (
    SELECT id FROM context.records WHERE id=p.id AND revision=p.revision LIMIT 1
) d
CROSS JOIN LATERAL (SELECT body FROM context.record_texts WHERE record_id=d.id LIMIT 1) t
LEFT JOIN LATERAL (
    SELECT m AS passages FROM context.preview_passages m
    WHERE m.record_id=d.id AND p.kind='headline' LIMIT 1
) b ON true
