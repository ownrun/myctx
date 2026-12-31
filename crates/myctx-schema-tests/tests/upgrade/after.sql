-- The same facts from the rules after the upgrade.
CREATE TABLE test.sensitive AS SELECT id FROM context.records WHERE sensitive;
-- The server opened every encrypted text into this table.
CREATE FUNCTION test.text(p_body text, p_sealed bytea) RETURNS text LANGUAGE sql STABLE SECURITY DEFINER AS $$
  SELECT CASE WHEN p_sealed IS NULL THEN p_body ELSE (SELECT o.body FROM test.opened o WHERE o.sealed = p_sealed) END $$;
-- The text of a document without the fields after it.
CREATE FUNCTION test.body(p_text text) RETURNS text LANGUAGE sql IMMUTABLE AS $$ SELECT split_part(p_text, E'\n\n## Secret fields\n', 1) $$;

CREATE FUNCTION test.opens_new(p_id uuid) RETURNS boolean LANGUAGE plpgsql AS $$
DECLARE n integer;
BEGIN
  BEGIN
    SELECT count(*) INTO n FROM context.read_approved(p_id, NULL);
    RAISE EXCEPTION USING ERRCODE = 'ZZ999';
  EXCEPTION WHEN SQLSTATE 'ZZ999' THEN NULL; END;
  RETURN n > 0;
END $$;
CREATE FUNCTION test.found_new() RETURNS TABLE (what text, name text, item text, val text) LANGUAGE sql AS $$
  SELECT DISTINCT 'search', test.name(s.record_id), q.word, NULL
  FROM test.words q, context.search_records(q.word, p_archived => 'include', p_limit => 100) s WHERE s.match_type <> 'fuzzy' OR s.page IS NOT NULL
  UNION ALL SELECT 'open with approval', test.name(id), '', NULL FROM test.sensitive WHERE test.is_assistant() AND test.opens_new(id)
$$;
CREATE FUNCTION test.seen_new() RETURNS TABLE (what text, name text, item text, val text) LANGUAGE sql AS $$
  SELECT 'find', test.name(id), '', CASE WHEN kind = 'document'
    THEN jsonb_build_array(title, space, tags, starts_on, ends_on, archived_at, external_key, created_by, updated_by, created_at, updated_at)
    ELSE jsonb_build_array(title, space, tags && '{no-embed}', sensitive, CASE WHEN archived_at >= (SELECT at FROM test.upgrade) THEN 'by the upgrade' ELSE archived_at::text END) END::text
  FROM context.records
  UNION ALL SELECT 'read', test.name(record_id), '', left(test.body(test.text(body, sealed)), 100) FROM context.record_texts JOIN context.records r ON r.id = record_id WHERE r.kind = 'document'
  UNION ALL SELECT 'level', test.name(id), '', context.my_record_access(id)::text FROM context.records
  UNION ALL SELECT 'change', test.name(id), '', NULL FROM context.records WHERE context.may_edit(id) AND (kind = 'document' OR archived_at IS NULL)
  UNION ALL SELECT 'shared', test.name(record_id), test.person(user_id), concat_ws(' ', role, added_by, added_at) FROM context.record_members
  UNION ALL SELECT 'shared', test.name(record_id), circle, concat_ws(' ', access, added_by, added_at) FROM context.record_circles
  UNION ALL SELECT 'key', test.name(record_id), key, concat_ws(' ', space, current) FROM context.record_keys
  UNION ALL SELECT 'link', test.name(from_id), test.name(to_id) || ' ' || relation, note || CASE WHEN relation <> 'attachment' THEN created_by::text ELSE '' END FROM context.record_links
  UNION ALL SELECT 'version', test.name(record_id), version::text, jsonb_build_array(title, test.text(body, sealed), mime_type, size_bytes, checksum, external_uri, replaced_at, created_by, created_at)::text
  FROM context.record_versions WHERE kind = 'file'
  UNION ALL SELECT 'page', test.name(record_id), concat_ws(' ', extractor, page_no), body FROM context.record_pages
  UNION ALL SELECT 'contents', '', sha256, NULL FROM context.blobs
  -- A field is a heading and a fenced text in one of the versions of its document.
  UNION ALL SELECT DISTINCT 'field', test.name(v.record_id), concat_ws(' ', x.name, x.value), NULL FROM context.record_versions v JOIN test.fields x ON x.document_id = v.record_id
  WHERE strpos(test.text(v.body, v.sealed), '### ' || x.name || E'\n\n~~~') > 0 AND strpos(test.text(v.body, v.sealed), E'~\n' || x.value || E'\n~~~') > 0
  UNION ALL SELECT DISTINCT 'earlier text', test.name(record_id), concat_ws(' ', title, left(test.body(test.text(body, sealed)), 40), tags, starts_on, ends_on), NULL FROM context.record_history
  WHERE kind = 'document'
  UNION ALL SELECT 'who saved', test.name(record_id), version::text, jsonb_build_array(changed_by, actor_app, change_reason, changed_at)::text FROM context.record_history
  WHERE kind = 'document' AND record_id NOT IN (SELECT document_id FROM test.fields)
  UNION ALL SELECT 'log', '', concat_ws(' ', table_name, action, id), jsonb_build_array(changed_by, actor_app, changed_at, space)::text FROM context.audit_log
  UNION ALL SELECT 'opened', test.name(r.id), concat_ws(' ', x.person, x.agent_id), count(*)::text FROM context.records r, context.record_reads(r.id) x GROUP BY 2, 3
  UNION ALL SELECT 'meaning', test.name(record_id), page_no::text, NULL FROM context.record_chunks WHERE model LIKE '%/here'
$$;
