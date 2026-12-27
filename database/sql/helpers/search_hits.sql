-- Search the way the server does: find the records, then read the excerpts as the caller. Only tests need it.
CREATE FUNCTION pg_temp.hits(q text, p_kind text DEFAULT null)
RETURNS TABLE (id uuid, match_type text, page integer, extractor integer, excerpt text, can_read boolean)
LANGUAGE sql AS $$
  SELECT w.record_id,w.match_type,w.page,w.extractor,context.page_match(w.record_id,w.extractor,w.page,q),w.can_read
  FROM context.search_records(q,p_kind=>p_kind,p_limit=>100) w
$$;
