-- List attachment and field matches the way the app does: rank through
-- keyword_window, then resolve the evidence under the caller's policies.
CREATE FUNCTION pg_temp.search_targets(q text, include_secrets boolean, ver integer)
RETURNS TABLE (doc uuid, kind text, file_id uuid, label text, page integer, excerpt text)
LANGUAGE sql AS $$
  SELECT w.doc_id,m->>'kind',(m->>'file_id')::uuid,coalesce(m->>'key',m->>'filename'),
         (m->>'page')::integer,m->>'excerpt'
  FROM context.keyword_window(q,NULL,NULL,false,100,NULL,true,false,NULL,NULL,
                              include_secrets,ver,true,'relevance') w
  CROSS JOIN LATERAL jsonb_array_elements(context.keyword_evidence(w.doc_id,w.evidence,q,ver)) m
$$;
