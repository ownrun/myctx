-- Authorization and ranking share one statement snapshot. The function
-- returns candidates only. Keep ordinary file hints private until the
-- selected page is read under the invoker's live file and page policies.
SELECT i.id,i.space,i.title,w.query_terms AS terms,i.tags,
       context.document_key(i.id,i.space,i.external_key) AS external_key,i.starts_on,i.ends_on,
       floor(extract(epoch FROM (i.ends_on-now()))/86400)::integer AS days_left,
       i.version,i.updated_at,context.person_name(i.updated_by) AS updated_by,i.created_at,i.archived_at,
       w.relevance AS score,w.match_kind AS match_type,w.exact AS exact_title,
       w.evidence AS matches,
       w.my_level AS my_access_level,w.access_us
FROM context.keyword_window($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,true,$11,$12,$13)
    WITH ORDINALITY w
CROSS JOIN LATERAL (SELECT * FROM context.documents WHERE id=w.doc_id LIMIT 1) i
ORDER BY w.ordinality
