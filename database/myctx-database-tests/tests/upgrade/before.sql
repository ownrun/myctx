-- What each caller gets from the rules before the upgrade, with the names of things instead of their IDs.
CREATE TABLE test.facts (state text, caller text, search boolean, what text, name text, item text, val text);
CREATE TABLE test.callers AS
SELECT username::text AS person, NULL::text AS agent FROM context.users UNION ALL SELECT person, name FROM test.agents;
-- A file and all its versions have the name of now. So has what comes from a document.
CREATE TABLE test.names AS
SELECT id, title::text AS name, archived_at IS NOT NULL AS in_archive FROM context.documents
UNION ALL
SELECT x.id, now.filename, d.archived_at IS NOT NULL FROM vault.entries e JOIN context.documents d ON d.id = e.document_id
JOIN vault.file_versions now ON now.entry_id = e.id AND now.replaced_at IS NULL
CROSS JOIN LATERAL (SELECT e.id UNION ALL SELECT v.id FROM vault.file_versions v WHERE v.entry_id = e.id) x;
CREATE FUNCTION test.name(p_id uuid) RETURNS text LANGUAGE sql STABLE SECURITY DEFINER AS $$
  SELECT coalesce((SELECT name FROM test.names WHERE id = p_id), 'unknown ' || p_id) $$;
CREATE FUNCTION test.person(p_id uuid) RETURNS text LANGUAGE sql STABLE SECURITY DEFINER AS $$ SELECT username FROM context.users WHERE id = p_id $$;
-- The log as it was, for what must not come from the new tables.
CREATE TABLE test.log AS SELECT * FROM context.audit_log;
-- since is the start of the request that saved the value.
CREATE TABLE test.fields AS
SELECT v.id, v.entry_id, e.document_id, e.name::text, x.value, v.created_at AS since,
  coalesce((SELECT n.created_at FROM vault.field_versions n WHERE n.entry_id = v.entry_id AND n.revision = v.revision + 1), e.archived_at) AS until,
  e.archived_at
FROM vault.field_versions v JOIN vault.entries e ON e.id = v.entry_id JOIN test.field_values x ON x.version_id = v.id;
CREATE TABLE test.words AS SELECT DISTINCT (regexp_matches(x.t, 'zq[a-z]+', 'g'))[1] AS word FROM (
  SELECT body FROM context.documents UNION ALL SELECT new_data ->> 'body' FROM context.audit_log
  UNION ALL SELECT concat(filename, ' ', description) FROM vault.file_versions UNION ALL SELECT body FROM vault.file_pages
  UNION ALL SELECT value FROM test.field_values) x (t)
UNION SELECT unnest('{passport,front,lease,registration,radio,travel}'::text[]);
CREATE TABLE test.secrets AS SELECT DISTINCT e.document_id AS doc, e.name::text AS field, NULL::uuid AS file FROM vault.entries e WHERE e.kind = 'field'
UNION ALL SELECT e.document_id, NULL, v.id FROM vault.entries e JOIN vault.file_versions v ON v.entry_id = e.id AND v.replaced_at IS NULL WHERE e.is_secret;
CREATE TABLE test.approvals AS SELECT id FROM vault.secret_approvals;
CREATE TABLE test.upgrade AS SELECT clock_timestamp() AS at;

CREATE FUNCTION test.is_assistant() RETURNS boolean LANGUAGE sql STABLE AS $$ SELECT current_setting('myctx.agent_id', true) <> '' $$;
-- Whether an approval opens it. Takes back what that did.
CREATE FUNCTION test.opens_old(doc uuid, field text, file uuid) RETURNS boolean LANGUAGE plpgsql AS $$
DECLARE answer jsonb;
BEGIN
  BEGIN
    answer := vault.request_secret_target(doc, field, NULL, file);
    RAISE EXCEPTION USING ERRCODE = 'ZZ999';
  EXCEPTION WHEN SQLSTATE 'ZZ999' THEN NULL; END;
  RETURN answer ->> 'status' = 'approved';
END $$;
CREATE FUNCTION test.found_old() RETURNS TABLE (what text, name text, item text, val text) LANGUAGE sql AS $$
  SELECT 'search', test.name(w.doc_id), q.word, NULL
  FROM test.words q, context.keyword_window(q.word, NULL, NULL, true, 100, NULL, true, false, NULL, NULL, true, 1, true, 'relevance') w WHERE w.match_kind <> 'fuzzy'
  UNION
  SELECT 'search', CASE WHEN m ->> 'file_id' IS NULL THEN test.name(w.doc_id) || ' (secret fields)' ELSE test.name((m ->> 'file_id')::uuid) END, q.word, NULL
  FROM test.words q, context.keyword_window(q.word, NULL, NULL, true, 100, NULL, true, false, NULL, NULL, true, 1, true, 'relevance') w,
    jsonb_array_elements(context.keyword_evidence(w.doc_id, w.evidence, q.word, 1) || w.evidence) m WHERE m ->> 'file_id' IS NOT NULL OR m ->> 'kind' = 'secret_field'
  UNION ALL
  SELECT 'open with approval', coalesce(test.name(s.file), test.name(s.doc) || ' (secret fields)'), '', NULL
  FROM test.secrets s WHERE test.is_assistant() AND test.opens_old(s.doc, s.field, s.file)
$$;
CREATE FUNCTION test.seen_old() RETURNS TABLE (what text, name text, item text, val text) LANGUAGE sql AS $$
  SELECT 'find', test.name(id), '', jsonb_build_array(title, space, tags, starts_on, ends_on, archived_at, external_key, created_by, updated_by, created_at, updated_at)::text
  FROM context.documents
  UNION ALL SELECT 'read', test.name(id), '', left(body, 100) FROM context.documents
  UNION ALL SELECT 'level', test.name(id), '', context.my_document_access(id)::text FROM context.documents
  UNION ALL SELECT 'change', test.name(id), '', NULL FROM context.documents WHERE context.my_document_access(id) >= 2 AND context.has_scope('context:write')
  UNION ALL SELECT 'shared', test.name(document_id), test.person(user_id), concat_ws(' ', role, added_by, added_at) FROM context.document_members
  UNION ALL SELECT 'shared', test.name(document_id), circle, concat_ws(' ', access, added_by, added_at) FROM context.document_circles
  UNION ALL SELECT 'key', test.name(document_id), key, concat_ws(' ', space, current) FROM context.document_keys
  UNION ALL SELECT 'link', test.name(from_id), test.name(to_id) || ' ' || CASE
      WHEN relation <> 'attachment' THEN relation WHEN from_id = test.d(3) THEN 'attached_document_2' ELSE 'attached_document' END,
    note || created_by FROM context.document_links
  UNION ALL SELECT 'link', test.name(document_id), test.name(id) || ' attachment', '' FROM vault.entries WHERE kind = 'file'
  -- A file has the access and place of its document.
  UNION ALL SELECT 'find', test.name(e.id), '', jsonb_build_array(v.filename, d.space, d.tags && '{no-embed}', e.is_secret, coalesce(e.archived_at::text, CASE WHEN d.archived_at IS NOT NULL THEN 'by the upgrade' END))::text
  FROM vault.entries e JOIN vault.file_versions v ON v.entry_id = e.id AND v.replaced_at IS NULL JOIN context.documents d ON d.id = e.document_id
  UNION ALL SELECT 'level', test.name(id), '', context.my_document_access(document_id)::text FROM vault.entries WHERE kind = 'file'
  UNION ALL SELECT 'change', test.name(id), '', NULL FROM vault.entries WHERE kind = 'file' AND vault.can_add_version(id)
  UNION ALL SELECT 'shared', test.name(e.id), test.person(m.user_id), concat_ws(' ', m.role, m.added_by, m.added_at) FROM vault.entries e JOIN context.document_members m USING (document_id) WHERE e.kind = 'file'
  UNION ALL SELECT 'shared', test.name(e.id), c.circle, concat_ws(' ', c.access, c.added_by, c.added_at) FROM vault.entries e JOIN context.document_circles c USING (document_id) WHERE e.kind = 'file'
  UNION ALL SELECT 'version', test.name(id), revision::text, jsonb_build_array(filename, description, mime_type, size_bytes, checksum, external_uri, replaced_at, created_by, created_at)::text FROM vault.file_versions
  UNION ALL SELECT 'page', test.name(file_id), concat_ws(' ', extractor, page_no), body FROM vault.file_pages
  UNION ALL SELECT 'contents', '', sha256, NULL FROM vault.blobs
  -- So has the new document with the fields.
  UNION ALL SELECT 'find', test.name(id) || ' (secret fields)', '', jsonb_build_array(title || ' (secret fields)', space, tags && '{no-embed}', true, archived_at::text)::text
  FROM context.documents WHERE id IN (SELECT document_id FROM test.fields)
  UNION ALL SELECT 'level', test.name(id) || ' (secret fields)', '', context.my_document_access(id)::text FROM context.documents WHERE id IN (SELECT document_id FROM test.fields)
  UNION ALL SELECT 'change', test.name(id) || ' (secret fields)', '', NULL FROM context.documents
  WHERE id IN (SELECT document_id FROM test.fields) AND NOT test.is_assistant() AND context.my_document_access(id) >= 2
  UNION ALL SELECT 'shared', test.name(document_id) || ' (secret fields)', test.person(user_id), concat_ws(' ', role, added_by, added_at) FROM context.document_members WHERE document_id IN (SELECT document_id FROM test.fields)
  UNION ALL SELECT 'shared', test.name(document_id) || ' (secret fields)', circle, concat_ws(' ', access, added_by, added_at) FROM context.document_circles WHERE document_id IN (SELECT document_id FROM test.fields)
  UNION ALL SELECT 'link', test.name(id), test.name(id) || ' (secret fields) secret_fields', '' FROM context.documents WHERE id IN (SELECT document_id FROM test.fields)
  UNION ALL SELECT 'field', test.name(e.document_id), concat_ws(' ', x.name, x.value), NULL FROM vault.field_versions v JOIN vault.entries e ON e.id = v.entry_id JOIN test.fields x ON x.id = v.id
  -- History.
  UNION ALL SELECT DISTINCT 'earlier text', test.name(document_id), concat_ws(' ', title, left(body, 40), tags, starts_on, ends_on), NULL FROM context.document_versions
  UNION ALL SELECT 'who saved', test.name(document_id), version::text, jsonb_build_array(changed_by, actor_app, change_reason, changed_at)::text FROM context.document_versions
  WHERE changed_fields && '{title,body,tags,starts_on,ends_on}'
  UNION ALL SELECT 'log', '', concat_ws(' ', table_name, action, id), jsonb_build_array(changed_by, actor_app, changed_at, space)::text FROM context.audit_log
  -- Who opened something secret, for the owners.
  UNION ALL SELECT 'opened', CASE WHEN keys IS NULL THEN x.filename ELSE test.name(d.id) || ' (secret fields)' END, concat_ws(' ', x.person, x.agent_id), count(*)::text
  FROM context.documents d, vault.secret_reads(d.id, 'sources-ui') x GROUP BY 2, 3
  UNION ALL SELECT 'meaning', test.name(document_id), '0', NULL FROM context.document_embeddings WHERE model LIKE '%/here'
  UNION ALL SELECT 'meaning', test.name(coalesce(file_id, document_id)) || CASE WHEN file_id IS NULL THEN ' (secret fields)' ELSE '' END, page_no::text, NULL
  FROM context.target_embeddings WHERE model LIKE '%/here' GROUP BY 2, 3
$$;
-- Ask everyone, with the functions for these rules.
CREATE PROCEDURE test.look(p_state text, p_rules text) LANGUAGE plpgsql AS $$
DECLARE c record;
BEGIN
  -- A list and a search check access in two ways, which must agree.
  FOR c IN SELECT * FROM test.callers, unnest('{off,on}'::text[]) search LOOP
    PERFORM test.act(c.person, c.agent), set_config('myctx.keyword_search', c.search, true),
      set_config('myctx.embedding_search', '{"model":"compatible/v1/3/here","extractors":[0,1,2],"protected":true}', true);
    IF current_user <> 'myctx_user' THEN RAISE EXCEPTION 'wrong role'; END IF;
    EXECUTE format('INSERT INTO test.facts SELECT %L, %L, %L, * FROM test.seen_%s()', p_state, coalesce(c.agent, c.person), c.search, p_rules);
    IF c.search = 'off' THEN
      EXECUTE format('INSERT INTO test.facts SELECT %L, %L, %L, * FROM test.found_%s()', p_state, coalesce(c.agent, c.person), c.search, p_rules);
    END IF;
    RESET ROLE;
  END LOOP;
END $$;
GRANT INSERT ON test.facts TO myctx_user;
