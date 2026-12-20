-- Authorization and ranking share one statement snapshot. The function
-- returns candidates only. Read metadata and ordinary file content under
-- the invoker's live point policies, bounded by the requested window.
SELECT i.id,i.space,i.title,w.query_terms AS terms,i.tags,i.external_key,i.starts_on,i.ends_on,
       floor(extract(epoch FROM (i.ends_on-now()))/86400)::integer AS days_left,
       i.version,i.updated_at,i.updated_by,i.created_at,i.archived_at,
       w.relevance AS score,w.match_kind AS match_type,w.exact AS exact_title,
       context.keyword_evidence(i.id,w.evidence,$1,$12) AS matches,
       w.my_level AS my_access_level,w.access_us
FROM context.keyword_window($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
    WITH ORDINALITY w
CROSS JOIN LATERAL (SELECT * FROM context.documents WHERE id=w.doc_id LIMIT 1) i
ORDER BY w.ordinality
